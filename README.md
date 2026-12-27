# Sync CIPP domains to DomainCanary

Add the verified Microsoft 365 domains for each tenant to a DomainCanary group named for that tenant. Rerun the script after onboarding a client. Existing monitored domains keep their groups, and removing a domain from the input leaves monitoring in place.

## Prerequisites and API key

Use PowerShell 7 or newer and a DomainCanary Business or Portfolio account. Create an API key under [Account data](https://domaincanary.com/dashboard/account/data#api-key). Have your secret store inject it as `DOMAINCANARY_API_KEY`, or supply a SecureString from a masked prompt as shown below.

For a live inventory, supply your CIPP API origin and inject a current Entra access token for that API as `CIPP_ACCESS_TOKEN`. Grant read access to the tenants and domains you manage. The script calls ListTenants and ListDomains. When ListDomains omits verification status, it also reads the tenant's Graph domains through ListGraphRequest. See [CIPP API authentication](https://docs.cipp.app/api-documentation/setup-and-authentication).

## Dry run

With both credentials in the environment:

```powershell
./Sync-CippToDomainCanary.ps1 -CippBaseUrl https://cipp-api.example.com -WhatIf
```

For an RMM export, supply CSV or a JSON array with the same fields. Include the Microsoft 365 tenant GUID as `tenantId` and an explicit verification flag. CIPP supplies this GUID as `customerId` in ListTenants.

```csv
tenant,tenantId,domain,isVerified
Example Company,11111111-2222-4333-8444-555555555555,example.org,true
Example Company,11111111-2222-4333-8444-555555555555,example.onmicrosoft.com,true
Example Company,11111111-2222-4333-8444-555555555555,pending.example.org,false
```

```powershell
$key = Read-Host 'DomainCanary API key' -AsSecureString
./Sync-CippToDomainCanary.ps1 -InputFile tenants.csv -DomainCanaryApiKey $key -DryRun
```

Preview reads the account and prints one group and name for each proposed addition. Both preview switches suppress all POST requests, including the optional check. File mode works without CIPP access and still needs a connection to DomainCanary. Add `-IncludeOnMicrosoft` to include names ending in `.onmicrosoft.com`. Provisioning treats `www.example.org` as `example.org`, so the bridge skips that alias and imports the parent only if the inventory verifies it separately.

## Scheduled RMM or Azure Automation run

Schedule a PowerShell 7 job with the script and your secret-store bindings. For live CIPP reads, have the job acquire a fresh access token for the CIPP app before each run. For an export, refresh the file before running the job.

```powershell
./Sync-CippToDomainCanary.ps1 -InputFile tenants.json -CheckPosture
```

Omit the preview switch to add domains. The optional check prints the DMARC policy and SPF result for each included domain. The bridge sends up to 100 names per group per call. A run that hits a rate limit waits and retries. A partial run can resume by reading the account again. Review skipped names in the job log. A plan-limit skip fails the job so your scheduler can flag it.

Both the script and the Rewst recipe append the full tenant GUID in brackets, for example `Example Company [11111111222243338444555555555555]`. They shorten only the display name to fit the 80 UTF-16 code unit limit. Tenants with the same display name get separate groups and client reports, even across separate runs. Review existing group assignments when moving from display-name-only groups or renaming a tenant.

## Publish the report address and check delivery

1. Open **Records to publish** for the group. Copy each domain's DMARC record and publish it in DNS. Keep the domain's current policy and any existing report addresses when adding the DomainCanary address to `rua=`.
2. Open the domain in DomainCanary and check that an aggregate report has arrived before routing its alerts to the client.

## Rewst workflow

Open [the recipe](rewst-workflow-recipe.json) alongside the Rewst workflow builder. It is a field mapping for a scheduled workflow. Select the CIPP integration for the client, bind a separate HTTP credential for DomainCanary, and keep the domains array as a JSON list. Preview the list of missing names before enabling the schedule.

For webhook alerts, enter the HTTPS receiver under **Account → Notifications → Webhook**. Save the signing secret in the receiver's secret store. Verify the timestamp and signature over the raw request bytes. Press **Send a test** and check that the receiver returns HTTP 200 for `webhook.test` without opening a ticket. Route alerts with a null domain, including `provider.failing`, to your internal MSP operations queue. For a domain alert, look up the exact domain and its client group. The [webhook reference](https://domaincanary.com/docs#webhook-signature) includes verification code.

## PSA email-to-ticket setup

In HaloPSA, ConnectWise PSA or Autotask, assign each client a dedicated inbound ticket address and route by recipient address. In DomainCanary, enter that address for the domain's alerts and digests and confirm it from the message in the queue. Turn off the weekly digest for the domain if the queue should receive only alerts.

## Security

Give the job access only to the tenants it manages. Store exports and job output with client data. Keep tokens out of arguments, transcripts and workflow histories. Both APIs require HTTPS. For a local test server only, pass `-AllowInsecureLocalhost` with an origin such as `http://127.0.0.1:9000` and use test credentials. The bridge rejects redirects.

[MIT license](LICENSE)
