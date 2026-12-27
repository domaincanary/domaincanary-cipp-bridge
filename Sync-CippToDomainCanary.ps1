#requires -Version 7.0
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Cipp')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Cipp')][uri]$CippBaseUrl,
    [Parameter(ParameterSetName = 'Cipp')][securestring]$CippAccessToken,
    [Parameter(Mandatory, ParameterSetName = 'File')][string]$InputFile,
    [uri]$DomainCanaryBaseUrl = 'https://domaincanary.com',
    [securestring]$DomainCanaryApiKey,
    [switch]$AllowInsecureLocalhost,
    [switch]$IncludeOnMicrosoft,
    [switch]$CheckPosture,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
function Get-Origin([uri]$Url) {
    if (!$Url.IsAbsoluteUri -or $Url.UserInfo -or $Url.Query -or $Url.Fragment -or $Url.AbsolutePath -ne '/') {
        throw 'Supply the API origin only, without credentials, path, query or fragment.'
    }
    if ($Url.Scheme -ne 'https' -and !($AllowInsecureLocalhost -and $Url.Scheme -eq 'http' -and $Url.Host -eq '127.0.0.1')) {
        throw 'API origins require HTTPS. Local HTTP tests require 127.0.0.1 and -AllowInsecureLocalhost.'
    }
    $Url.GetLeftPart([UriPartial]::Authority)
}

function Get-Token([securestring]$Value, [string]$Variable) {
    if (!$Value) {
        $plain = [Environment]::GetEnvironmentVariable($Variable)
        if ([string]::IsNullOrWhiteSpace($plain)) { throw "Missing credential in $Variable." }
        $Value = ConvertTo-SecureString $plain -AsPlainText -Force
    }
    $Value
}

function Invoke-Api([string]$Uri, [securestring]$Token, [hashtable]$Payload) {
    $request = @{
        Uri = $Uri
        Method = 'GET'
        Authentication = 'Bearer'
        Token = $Token
        AllowUnencryptedAuthentication = [bool]$AllowInsecureLocalhost
        MaximumRedirection = 0
        SkipHttpErrorCheck = $true
        TimeoutSec = 90
        Verbose = $false
        Debug = $false
    }
    if ($Payload) {
        $request.Method = 'POST'
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = ConvertTo-Json $Payload -Depth 4 -Compress
    }
    for ($attempt = 0; ; $attempt++) {
        try { $response = Invoke-WebRequest @request }
        catch { throw "Request to $(([uri]$Uri).AbsolutePath) failed. Check the origin and network." }
        if ($response.StatusCode -eq 200) {
            try { return ,(ConvertFrom-Json -InputObject $response.Content -NoEnumerate) }
            catch { throw "Invalid JSON from $(([uri]$Uri).AbsolutePath)." }
        }
        if ($response.StatusCode -ne 429 -or $attempt -ge 3) {
            throw "HTTP $($response.StatusCode) from $(([uri]$Uri).AbsolutePath)."
        }
        # DomainCanary's account limit uses a ten-minute window when no header is supplied.
        $seconds = 600
        $after = [string]($response.Headers['Retry-After'] | Select-Object -First 1)
        if ($after -match '^\d+$') { $seconds = [double]$after }
        elseif ($after) {
            $date = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse($after, [ref]$date)) {
                $seconds = [Math]::Max(0, [Math]::Ceiling(($date - [DateTimeOffset]::UtcNow).TotalSeconds))
            }
        }
        if ($seconds -gt 900) { throw 'Retry-After exceeds 15 minutes. Rerun after the limit expires.' }
        Write-Warning "Rate limited. Retrying in $seconds seconds."
        Start-Sleep -Seconds $seconds
    }
}

function Get-CippRows([string]$Path) {
    $result = Invoke-Api "$cippOrigin/api/$Path" $cippKey
    if ($null -ne $result.PSObject.Properties['Results']) { $result = $result.Results }
    if ($null -eq $result -or $result -is [string]) { throw 'Unexpected CIPP response.' }
    $result
}

function Get-Inventory {
    if ($InputFile) {
        switch ([IO.Path]::GetExtension($InputFile)) {
            '.csv' { Import-Csv -LiteralPath $InputFile }
            '.json' { Get-Content -LiteralPath $InputFile -Raw | ConvertFrom-Json }
            default { throw 'InputFile must be a JSON or CSV export.' }
        }
        return
    }
    foreach ($tenant in (Get-CippRows 'ListTenants')) {
        if (!$tenant.defaultDomainName -or !$tenant.displayName) { throw 'Incomplete CIPP tenant.' }
        $filter = [uri]::EscapeDataString($tenant.defaultDomainName)
        $domains = @(Get-CippRows "ListDomains?tenantFilter=$filter")
        $verified = @{}
        if (@($domains | Where-Object { $null -eq $_.isVerified }).Count) {
            # Some CIPP versions project only id, isDefault and isInitial from Graph.
            foreach ($item in (Get-CippRows "ListGraphRequest?tenantFilter=$filter&Endpoint=domains&%24select=id,isVerified")) {
                if (!$item.id -or $null -eq $item.isVerified) { throw 'Missing Graph verification status.' }
                $verified[$item.id] = $item.isVerified
            }
        }
        foreach ($item in $domains) {
            if (!$item.id) { throw 'Missing CIPP domain id.' }
            [pscustomobject]@{
                tenant = $tenant.displayName
                tenantId = $tenant.customerId
                domain = $item.id
                isVerified = $item.isVerified ?? $verified[$item.id]
            }
        }
    }
}

$origin = Get-Origin $DomainCanaryBaseUrl
$key = Get-Token $DomainCanaryApiKey 'DOMAINCANARY_API_KEY'
if (!$InputFile) {
    $cippOrigin = Get-Origin $CippBaseUrl
    $cippKey = Get-Token $CippAccessToken 'CIPP_ACCESS_TOKEN'
}

# Finish reading and validating the inventory before the first write.
$groups = @{}
$owners = @{}
foreach ($row in (Get-Inventory)) {
    if ([string]$row.isVerified -notin 'true', 'false') { throw 'Every domain needs a true or false isVerified value.' }
    if ([string]$row.isVerified -eq 'false') { continue }
    $name = ([string]$row.domain).Trim().TrimEnd('.').ToLowerInvariant()
    if ($name.Length -gt 253 -or $name -notmatch '^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$') {
        throw 'Invalid domain in inventory. Supply a DNS name in ASCII or punycode.'
    }
    if (!$IncludeOnMicrosoft -and $name.EndsWith('.onmicrosoft.com')) { continue }
    if ($name -match '^www\..+\..+$') {
        Write-Warning "Skipping $name because provisioning would register its parent."
        continue
    }
    $label = ([string]$row.tenant).Trim()
    if (!$label -or $label -match '\p{Cc}') { throw 'Missing or invalid tenant display name.' }
    $tenantId = [guid]::Empty
    if (![guid]::TryParseExact(([string]$row.tenantId).Trim(), 'D', [ref]$tenantId) -or $tenantId -eq [guid]::Empty) {
        throw 'Every verified tenant needs its Microsoft 365 tenant GUID.'
    }
    $suffix = ' [' + $tenantId.ToString('N') + ']'
    $limit = 80 - $suffix.Length
    if ($label.Length -gt $limit) {
        if ([char]::IsHighSurrogate($label[$limit - 1])) { $limit-- }
        $label = $label.Substring(0, $limit).TrimEnd()
    }
    $group = $label + $suffix
    if (!$groups.ContainsKey($group)) {
        $groups[$group] = [Collections.Generic.List[string]]::new()
    }
    if ($owners.ContainsKey($name)) {
        if ($owners[$name] -ne $group) { throw "$name occurs in multiple groups." }
        continue
    }
    $owners[$name] = $group
    $groups[$group].Add($name)
}

$current = Invoke-Api "$origin/api/v1/domains" $key
if ($current.domains -isnot [array]) { throw 'Invalid monitored domain list.' }
$existing = @{}
foreach ($item in $current.domains) {
    if (!$item.name) { throw 'Missing monitored domain name.' }
    $existing[$item.name] = $item.group
}
$preview = $DryRun -or $WhatIfPreference
$failed = 0
foreach ($group in ($groups.Keys | Sort-Object)) {
    $names = @($groups[$group] | Sort-Object)
    $missing = @(foreach ($name in $names) {
        if (!$existing.ContainsKey($name)) { $name }
        elseif ($existing[$name] -ne $group) { Write-Warning "$name is already monitored in another group or ungrouped." }
    })
    for ($i = 0; $i -lt $missing.Count; $i += 100) {
        $batch = @($missing[$i..([Math]::Min($i + 99, $missing.Count - 1))])
        if ($preview) {
            foreach ($name in $batch) { Write-Output "Would add [$group] $name" }
        } elseif ($PSCmdlet.ShouldProcess($group, "Add $($batch -join ', ')")) {
            $result = Invoke-Api "$origin/api/v1/domains" $key @{ domains = $batch; group = $group }
            if ($result.added -isnot [array] -or $result.skipped -isnot [array] -or
                $result.added.Count + $result.skipped.Count -ne $batch.Count) { throw 'Incomplete provisioning response.' }
            Write-Output "[$group] Added $($result.added.Count), skipped $($result.skipped.Count)."
            foreach ($skip in $result.skipped) {
                Write-Warning "$($skip.name): $($skip.reason)"
                if ($skip.reason -ne 'already-added') { $failed++ }
            }
        }
    }
    if ($CheckPosture -and !$preview) {
        $rows = for ($i = 0; $i -lt $names.Count; $i += 100) {
            $batch = @($names[$i..([Math]::Min($i + 99, $names.Count - 1))])
            $report = Invoke-Api "$origin/api/v1/check" $key @{ domains = $batch }
            if ($report.rows -isnot [array] -or $report.rows.Count -ne $batch.Count) { throw 'Incomplete check response.' }
            $report.rows | Select-Object @{n='Group';e={$group}}, domain, dmarcPolicy, spf
        }
        $rows | Format-Table -AutoSize | Out-String -Width 500 | Write-Output
    }
}
if ($failed) { throw "$failed domain(s) could not be added. Review the skipped reasons." }
