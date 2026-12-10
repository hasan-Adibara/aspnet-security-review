# ASP.NET security review: the configuration is the attack surface, and the machineKey is the crown jewel

ASP.NET is the framework where I most often find serious vulnerabilities in applications that passed every automated scan. The reason is structural: the platform's deepest failure modes -- ViewState deserialization, machineKey compromise, legacy SOAP endpoints, dual-parser quirks -- live in configuration and framework mechanics that signature-based tooling does not model. My thesis: an ASP.NET review that does not reason about the machineKey and the ViewState MAC lifecycle is a surface inspection of a building whose foundation nobody checked. In this stack the configuration *is* the attack surface, and the review's product is the gap between what `web.config` claims to enforce and what the runtime actually honors.

## ViewState is either authenticated input or remote code execution

WebForms serializes page state into the `__VIEWSTATE` field, protected by MAC validation keyed on the machineKey, with encryption controlled by `viewStateEncryptionMode` and per-page settings. The historic industry failure was `enableViewStateMac="false"` -- treating ViewState as trusted client input, which makes every page a `LosFormatter`/`ObjectStateFormatter` deserialization endpoint. With MAC enabled, the picture improves only as far as the key is secret and unique: a signed ViewState remains a deserialization sink, and the gadget research behind CVE-2020-0688 (Exchange's default static `validationKey` in `web.config`) demonstrated that a known machineKey converts any ViewState into code execution via `ObjectStateFormatter` gadget chains -- no memory-corruption bug required. The MAC generation itself matters: under the legacy MAC-inclusion algorithm, keys derived with the pre-4.5 defaults (`SHA1`-based, no per-page mac generation) are weaker than the framework's modern posture, and `App_Browsers` or machine-level `web.config` can silently change which algorithm a farm uses:

```
<machineKey validation="SHA1" validationKey="..." decryption="AES" decryptionKey="..." />
<pages enableViewStateMac="true" viewStateEncryptionMode="Auto" />
```

The meaning underneath: the security of every WebForms page collapses to the secrecy and uniqueness of one config element. Attackers stopped needing a deserialization bug -- they need a key leak: a `web.config` exposed via path traversal, a source repo, a backup file (`web.config.bak`, `_vti_cnf` leftovers), or a shared machineKey across a farm provisioned by copying files. The review therefore treats machineKey as a crown-jewel-class secret, graded with the severity of a database password, because functionally that is what it is.

## The key-ring collapse

The model that organizes this whole review is what I call the key-ring collapse: in any framework where one symmetric secret validates both integrity and identity -- the ASP.NET machineKey, the Core data-protection key ring, the signing key behind forms-auth tickets -- every consumer sharing that secret becomes the same trust domain, and compromise of the secret collapses every boundary the architecture drew. The collapse is total in a way ordinary vulnerabilities are not: a SQL injection affects the queries it reaches; a shared machineKey affects every page, every auth ticket, every postback, on every server that holds the key, retroactively -- because ViewState can be forged for requests that happened years ago if any capture exists, and auth cookies minted with a leaked decryptionKey carry any identity the attacker names. The model gives the review its central question, asked at every layer: what single secret, if it leaks, collapses how much? For WebForms the answer is the machineKey. For ASP.NET Core it is the data-protection key ring, which unprotects auth cookies, anti-forgery tokens, and anything else routed through `IDataProtector`. For a farm, the collapse compounds: one key copied across eight servers means one leak is eight servers' worth of trust, and the rotation procedure -- which requires synchronized restarts -- is exactly the procedure teams defer. When I audit a .NET estate, the first hour goes to key provenance -- where the key was generated, where it traveled, how many hosts hold it -- because every other finding in the review is priced relative to the collapse boundary the keys define.

## The dual-parser era taught a lesson nobody archived

ASP.NET historically resolved requests through more than one parsing path, and the divergences produced a whole bypass class: `Request["x"]` searches QueryString, Form, Cookies, and ServerVariables in a fixed order, so a value can arrive through the collection the developer never considered; path normalization differences (`~` resolution, `%2f`, trailing-slash and case behaviors patched across generations) separated the path authorization inspected from the path served; and request validation (`validateRequest`) was eventually disclaimed by Microsoft as a security boundary. Modern ASP.NET Core merged most of this, but the audit habit survives: for every authorization check, ask which parser reads the input and which parser acts on it -- are they the same one? Middleware that inspects `HttpContext.Request.Path` while routing serves a normalized path, or an `[Authorize]` on a controller while a Razor page convention bypasses it, is the same class in modern dress.

## Legacy endpoints are where decommissioning never happened

Mature ASP.NET estates keep accidental endpoints alive: `.asmx` SOAP services with `BasicHttpBinding` and no transport security, WCF services whose `includeExceptionDetailInFaults="true"` leaks contracts and internals, `trace.axd` and `elmah.axd` diagnostic endpoints exposing headers and full exception state, and handler misconfigurations in the `httpHandlers`/`handlers` sections. The remote-only flags (`customErrors mode="RemoteOnly"`, trace `localOnly="true"`) are correct for the internet perimeter and meaningless on an internal network where the attacker already sits. The review greps the config systematically rather than probing URLs reactively, because the `web.config` tells you what *should* be exposed and the discrepancy between that and the deployed handlers is usually the finding.

## The operator decision path through a .NET estate

The review has forks, and the wrong turns are consistent. Fork one: start with the application's auth flows or the configuration spine? The tempting option is the auth flows -- login, session, password reset -- because that is where web reviews conventionally start. Wrong turn for this stack: the config spine (machineKey provenance, customErrors, handler registrations, connection strings) is cheap to read, often decisive, and changes the interpretation of everything the auth review later finds. Config first, flows second. Fork two: a ViewState forgery PoC is possible with a recovered key -- fire it at production? The tempting option is to prove RCE end-to-end on the live app, because "Critical needs proof." Wrong turn: a successful `ObjectStateFormatter` gadget chain executes code on the client's production server, and the execution's side effects are yours to explain in the incident the client's EDR will raise. The right instrument is a staging mirror or, failing that, a harmless gadget that flips a benign observable with the client watching. Fork three: the farm shows `validation of viewstate MAC failed` errors in logs -- exploit indicator or ops noise? The tempting option is to log it as attack evidence. Wrong turn half the time: that same error is the canonical signature of a farm whose nodes hold different machineKeys after a node rebuild -- an availability bug that is simultaneously the strongest hint the keys are managed by hand, which is precisely the condition that produces the shared-key finding. Read it as evidence about key hygiene first and attack evidence second. The unifying rule: in this stack the highest-value moves are reads -- config files, logs, key-ring directories -- and the writes are confirmations to be staged, not openers.

## The hardening that actually correlates with fewer incidents

Controls that demonstrably move the needle in this stack: generate machineKey uniquely per server and treat any leakage as an incident, not a config change; `customErrors mode="On"` with real error pages so stack traces and assembly versions stop leaking; no `compilation debug="true"` in production; `requireSSL`, `HttpOnly`, and `SameSite` on forms-auth cookies with sliding expiration reviewed against session fixation; and TLS posture matching the framework version's cipher support. On the Core side: secrets out of `appsettings.json` and out of the repo, `UseDeveloperExceptionPage` confined to the development environment, and the data-protection key ring audited for location and persistence -- its modern analogue to the machineKey, with the same property that one shared key ring collapses the trust model of every consumer.

| Config element | Compromise outcome | Detection artifact | Remediation cost |
|---|---|---|---|
| shared/leaked machineKey | RCE via signed ViewState | no in-app trace; key provenance only | rotation + farm redeploy |
| enableViewStateMac=false | deserialization on every page | anomalous __VIEWSTATE size/entropy | one flag + regression test |
| trace.axd/elmah.axd on | internal paths, cookies, headers | access logs to /trace.axd | hours |
| customErrors Off | stack traces, framework versions | error-page cache | hours |
| includeExceptionDetailInFaults | WCF contract + internals leak | SOAP fault logs | hours |
| data-protection key ring shared | forged auth cookies on Core | key-ring file ACLs, 4624/4663 on key dir | days |

## Quantitative reality: key lengths, ViewState sizes, and why leaks beat math

The cryptography here deserves honest arithmetic, because it explains the attacker's actual strategy. A properly generated `validationKey` runs up to 128 hex characters -- 512 bits -- and `decryptionKey` up to 48 hex (192 bits); brute-forcing either is not a project, it is physics. That is why every real-world machineKey compromise I have handled was a leak, never a break: a config file in a repo, a deployment guide with a sample key left in production, a farm cloned from a golden image, an Exchange server that had never regenerated its defaults. The attacker's economics follow the same line -- one `grep` of GitHub for a vendor's sample `validationKey` outperforms any cryptanalysis by dozens of orders of magnitude, which is why the review's crypto section is really a provenance section. ViewState sizing is the other practical number: legitimate WebForms state for a complex page runs tens of kilobytes after compression, while a forged gadget chain payload typically lands in the 5-15 KB range once Base64-encoded, which is why the "abnormally large or abnormally shaped __VIEWSTATE" detection is signal rather than noise. On the Core side, data-protection keys default to 90-day rotation with policy-driven lifetime -- a clock that makes "when was this key ring last rotated" a question with an auditable answer.

## Defender telemetry: what remains observable when config trust fails

MachineKey compromise is silent by design -- a forged ViewState generates no exception -- so detection lives at the edges. What I build on: IIS logs filtered for POST bodies with abnormally large `__VIEWSTATE` values (forged gadget chains are long; legitimate state is bounded), which catches both the exploit and most tooling; ELMAH/error log access patterns -- attackers who find the diagnostic endpoints read them repeatedly, and the reads are logged; file integrity monitoring on `web.config` and the data-protection key ring directory (Sysmon Event ID 11 file-create and 2 file-time-change on the key ring path, Windows Security 4663 for object access) because key material tampering is filesystem-visible even when protocol traffic is not; and Event 4625/4624 baselining on the auth cookie path. The honey element: a canary page whose ViewState is never legitimately posted from outside -- any large POST to it is a ViewState attack attempt with near-zero false positives.

## Cost accounting: how loud is a .NET review

The ASP.NET review is one of the quietest engagement types available, and the ledger explains why it should be the default over scan-driven testing on this stack. Config review, key-provenance tracing, repo and backup hunting, log analysis: zero packets, entirely file reads and question-asking. The active probes it needs are small and low-noise: one request each to suspected `.asmx`/`.axd` endpoints, one ViewState tamper to check MAC enforcement (an unsigned payload that returns the MAC-validation error is proof the control is on -- a single POST, logged as a routine 500). The loud tiers are the PoCs: a successful deserialization chain executes attacker code under the app-pool identity and lights up EDR process-lineage telemetry (`w3wp.exe` spawning `cmd.exe` is one of the oldest signatures in the Windows world), and a forged-auth-cookie test produces exactly the anomalous-logon pattern the detection section describes. The discipline: MAC-enforcement checks run live, execution proofs run staged, and every PoC's expected EDR visibility is agreed with the client's security team in advance.

## Failure modes and how they announce themselves

Failure one: the MAC-enforcement tamper returns a 200 instead of the MAC-validation error. Before celebrating, check what you actually posted -- some frameworks ignore a malformed field entirely rather than processing it, and a 200 to garbage input is not deserialization. Right recovery: verify the signature format against a legitimately captured ViewState first, byte for byte, then re-tamper; the difference between "ignored" and "processed" is which bytes you flipped. Failure two: `trace.axd` returns 403 from the external test box and the review marks it closed. Wrong turn -- RemoteOnly means remote-blocked, and the review's own thesis is that internal attackers exist; the right check is from an internal vantage point, which is also why external-only .NET reviews structurally under-report this class. Failure three: the key-ring audit finds nothing under the default paths, and the reviewer concludes no keys exist. Wrong turn: the key ring can live anywhere (`PersistKeysToFileSystem` accepts arbitrary paths, and container deployments frequently relocate it). Right recovery: read the application's own startup configuration for the key-storage calls before concluding anything, and check the app-pool identity's effective ACLs on whatever path it resolves.

## The finding that keeps repeating

One admission, phrased honestly: the finding I have now pulled from three separate .NET estates was the same shape -- a machineKey shared across a web farm since provisioning, copied from a vendor's deployment guide, with the validation key also present in a public GitHub repository for that vendor's product. None of the three estates had a deserialization bug. None of them needed one -- the key-ring equivalent on ASP.NET Core deserves the same discipline, and it is checkable in minutes:

```
# audit where the data-protection key ring lives and who can read it
Get-ChildItem "$env:ProgramData\Microsoft\ASP.NET" -ErrorAction SilentlyContinue
Get-ChildItem "$env:LOCALAPPDATA\ASP.NET\DataProtection-Keys" \
  -ErrorAction SilentlyContinue | Select-Object Name, LastWriteTime
# keys writable by the app-pool identity and portable off-host = rotation debt
```

In ASP.NET the machineKey is the whole game -- leak one config element and every page's protection becomes a signature you are allowed to forge.
## The dialectic: the strongest defense, stated honestly

State the .NET defense at its best. A hardened ASP.NET estate can genuinely hold: machine keys generated per-server via DPAPI or a key ring service with no shared `<machineKey>` element in web.config at all, ViewState MAC validation and encryption both enforced with `EnableViewStateMac=true` as the non-negotiable default it now is, legacy ASMX and Remoting endpoints decommissioned rather than firewalled, and patch-level currency on the framework itself so CVE-2020-0688-class control-state abuse dies at the key. Stated that way, the classic kill chain -- leak key, forge ViewState, RCE -- has no first step.

The bypass evolution against that posture, rung by rung. Per-server keys die to the estate, not the host: one forgotten staging server or one MSDeploy package with the key baked in, and the key ring has a hole -- hygiene is only as airtight as the weakest artifact pipeline.  Legacy endpoint decommissioning dies to the archaeological reality of .NET estates: applications where the old .asmx is gone but the handler mappings remain, so the route 404s in testing and executes under the right verb. Framework currency dies to the app pool's true identity: patched runtime, unpatched NuGet dependencies. The defense holds where configuration, code, and supply chain are governed by the same review --

## End-to-end trace: one ViewState, from leak to shell

Follow one artifact: a forged __VIEWSTATE field, base64, that becomes a process.

1. Leak. The tester obtains validationKey and decryptionKey -- a public repo, an error page that echoed the key ring, or CVE-2020-0688's predictable default when keys were never set. Transition: configuration becomes a cryptographic capability.
2. Forge. The attacker builds a serialized `ObjectStateFormatter` payload with a gadget chain matched to the server's GAC, signs it with the validation key, encrypts with the decryption key. Transition: capability becomes a valid authentication artifact.
3. Injection. The payload is POSTed as __VIEWSTATE to any page that reads view state -- no user interaction required beyond one request.

. Transition: code becomes a foothold on the application pool identity.
6. Consolidation. From app-pool identity,. Transition: one app's compromise becomes the server's.

Every hop after 2 is application-neutral. ## Actor tiers: the same leak, three opponents

Script kiddie: runs ysoserial.net with the first working gadget against every ASP.NET app in scope, generating W3C noise and crash dumps. Defenders see event 1309 with serialized type names -- the telemetry their noise guarantees.

Organized intrusion set: fingerprints the framework version and GAC first, picks the gadget that loads silently on that host, and sends one request. No crash, no 1309; the only artifacts are a 200 in the access log and the outbound beacon of the shell. Defenders see a normal POST from a normal IP; almost nobody decodes __VIEWSTATE payloads.

Advanced actor: never leaks a key because they never need one. They abuse the trust the configuration grants: a ViewState that is only MAC'd (not encrypted) can be read and analyzed for structure; a machine key rotation ceremony that leaves old keys accepted gives a window; or they target the debugging artifacts -- ELMAH logs, trace.axd, the source of the config itself. Nothing is forged; the system was used as configured -- the tier your WAF rules cannot see.

## Detection engineering artifact: KQL for the deserialization moment

The honest telemetry lives in .NET exception records:

```
EventID=1309
| where EventData has_any ("ObjectStateFormatter", "TypeNameHandling",
      "BinaryFormatter", "LosFormatter")
| extend gadget_hint = extract(@"(System\.\w+\.\w+)", 1, EventData)
| summarize payloads=count(), first=min(TimeGenerated), last=max(TimeGenerated)
    by Computer, gadget_hint
| where payloads > 2 or gadget_hint has "Serialization"
```

False-positive budget: 1309 fires for every unhandled ASP.NET exception, and a busy misconfigured app can emit thousands per day -- that is why the rule keys on serializer type names in the exception text, which ordinary business exceptions never contain. On the estates I have baselined, the rule fires less than once per month after excluding the two or three known-dev boxes. The cost you cannot waive: Event 1309 must include exception detail -- if `remoteErrorsOnly` is set, the rule goes blind, and the same setting that quiets your logs quiets the sensor.

## What I would hunt next

Three surfaces this topic implies. Key-ring provenance: I would hunt where machine keys actually come from in the estate -- source control history, build templates, MSDeploy parameter files -- because one key in one artifact pipeline invalidates per-server hygiene estate-wide. Gadget inventory: I would hunt the assemblies loaded in each app's GAC and match them against known ysoserial.net gadget availability, turning "is it exploitable" from a guess into a table. The framework has spent twenty years hardening the front door; the interesting surfaces are the ones the inventory forgot.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
