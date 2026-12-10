# ASP.NET security review: the configuration is the attack surface, and the machineKey is the crown jewel

ASP.NET is the framework where I most often find serious vulnerabilities in applications that passed every automated scan. The reason is structural: the platform's deepest failure modes -- ViewState deserialization, machineKey compromise, legacy SOAP endpoints, dual-parser quirks -- live in configuration and framework mechanics that signature-based tooling does not model. My thesis: an ASP.NET review that does not reason about the machineKey and the ViewState MAC lifecycle is a surface inspection of a building whose foundation nobody checked. In this stack the configuration *is* the attack surface, and the review's product is the gap between what `web.config` claims to enforce and what the runtime actually honors.

## ViewState is either authenticated input or remote code execution

WebForms serializes page state into the `__VIEWSTATE` field, protected by MAC validation keyed on the machineKey, with encryption controlled by `viewStateEncryptionMode` and per-page settings. The historic industry failure was `enableViewStateMac="false"` -- treating ViewState as trusted client input, which makes every page a `LosFormatter`/`ObjectStateFormatter` deserialization endpoint. With MAC enabled, the picture improves only as far as the key is secret and unique: a signed ViewState remains a deserialization sink, and the gadget research behind CVE-2020-0688 (Exchange's default static `validationKey` in `web.config`) demonstrated that a known machineKey converts any ViewState into code execution via `ObjectStateFormatter` gadget chains -- no memory-corruption bug required. The MAC generation itself matters: under the legacy MAC-inclusion algorithm, keys derived with the pre-4.5 defaults (`SHA1`-based, no per-page mac generation) are weaker than the framework's modern posture, and `App_Browsers` or machine-level `web.config` can silently change which algorithm a farm uses:

```
<machineKey validation="SHA1" validationKey="..." decryption="AES" decryptionKey="..." />
<pages enableViewStateMac="true" viewStateEncryptionMode="Auto" />
```

The meaning underneath: the security of every WebForms page collapses to the secrecy and uniqueness of one config element. Attackers stopped needing a deserialization bug -- they need a key leak: a `web.config` exposed via path traversal, a source repo, a backup file (`web.config.bak`, `_vti_cnf` leftovers), or a shared machineKey across a farm provisioned by copying files. The review therefore treats machineKey as a crown-jewel-class secret, graded with the severity of a database password, because functionally that is what it is.

## The dual-parser era taught a lesson nobody archived

ASP.NET historically resolved requests through more than one parsing path, and the divergences produced a whole bypass class: `Request["x"]` searches QueryString, Form, Cookies, and ServerVariables in a fixed order, so a value can arrive through the collection the developer never considered; path normalization differences (`~` resolution, `%2f`, trailing-slash and case behaviors patched across generations) separated the path authorization inspected from the path served; and request validation (`validateRequest`) was eventually disclaimed by Microsoft as a security boundary -- XSS defenses built on it were defenses built on a convenience flag. Modern ASP.NET Core merged most of this, but the audit habit survives: for every authorization check, ask which parser reads the input and which parser acts on it -- are they the same one? Middleware that inspects `HttpContext.Request.Path` while routing serves a normalized path, or an `[Authorize]` on a controller while a Razor page convention bypasses it, is the same class in modern dress. The rule: when a framework parses a request through more than one code path, authorization written against one path is decoration.

## Legacy endpoints are where decommissioning never happened

Mature ASP.NET estates keep accidental endpoints alive: `.asmx` SOAP services with `BasicHttpBinding` and no transport security, WCF services whose `includeExceptionDetailInFaults="true"` leaks contracts and internals, `trace.axd` and `elmah.axd` diagnostic endpoints exposing headers and full exception state, `webresource.axd`/`ScriptResource.axd` handlers whose older versions enabled cryptographic padding oracles, and handler misconfigurations in the `httpHandlers`/`handlers` sections. The remote-only flags (`customErrors mode="RemoteOnly"`, trace `localOnly="true"`) are correct for the internet perimeter and meaningless on an internal network where the attacker already sits. The review greps the config systematically rather than probing URLs reactively, because the `web.config` tells you what *should* be exposed and the discrepancy between that and the deployed handlers is usually the finding. An `.asmx` service reachable internally with `authentication mode="None"` and no binding security is not a misconfiguration; it is the organization's real trust model, accidentally published.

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

## Defender telemetry: what remains observable when config trust fails

MachineKey compromise is silent by design -- a forged ViewState generates no exception -- so detection lives at the edges. What I build on: IIS logs filtered for POST bodies with abnormally large `__VIEWSTATE` values (forged gadget chains are long; legitimate state is bounded), which catches both the exploit and most tooling; ELMAH/error log access patterns -- attackers who find the diagnostic endpoints read them repeatedly, and the reads are logged; file integrity monitoring on `web.config` and the data-protection key ring directory (Sysmon Event ID 11 file-create and 2 file-time-change on the key ring path, Windows Security 4663 for object access) because key material tampering is filesystem-visible even when protocol traffic is not; and Event 4625/4624 baselining on the auth cookie path, since forged cookies produce logons with correct identity but anomalous source and time patterns. The honey element: a canary page whose ViewState is never legitimately posted from outside -- any large POST to it is a ViewState attack attempt with near-zero false positives.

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

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
