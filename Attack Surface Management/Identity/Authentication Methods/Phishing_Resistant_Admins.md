# Privileged Identity Phishing-Resistant Authentication Assessment

## Overview

This KQL query assesses the adoption of phishing-resistant authentication among privileged Microsoft Entra ID identities by analyzing successful interactive sign-ins over the previous 30 days.

The query identifies administrative accounts using the `IdentityInfo` table and correlates these identities with authentication activity recorded in the `SigninLogs` table.

The primary objective is to identify privileged identities that continue to use phishable authentication methods, including traditional passwords, SMS, Microsoft Authenticator push notifications and other non-phishing-resistant methods.

Privileged identities represent a particularly sensitive attack surface because compromising an administrative account may allow an attacker to modify security configurations, elevate privileges, establish persistence or access sensitive organizational resources.

## Data Sources

| Table | Description |
|---|---|
| `IdentityInfo` | Identity information, including Microsoft Entra ID object identifiers, User Principal Names and reported assigned administrative roles. |
| `SigninLogs` | Microsoft Entra ID sign-in logs containing authentication methods, authentication results and user identity information. |

## Requirements

- Microsoft Sentinel or a Log Analytics workspace containing the required tables.
- Microsoft Entra ID sign-in log ingestion enabled.
- `IdentityInfo` populated with identity and role assignment information.
- Sufficient log retention to cover the configured lookback periods.
- Read access to both tables.

## Configuration

The default authentication lookback period is 30 days.

```kql
let Lookback = 30d;
```

The identity information lookback period is configured separately:

```kql
| where TimeGenerated > ago(14d)
```

The identity lookback determines which identity records are considered when identifying administrative accounts.

The authentication lookback determines how much historical authentication activity is evaluated.

Increasing the authentication lookback may improve the likelihood of identifying infrequently used authentication methods. However, historical authentication activity may no longer reflect the current security configuration of an identity.

## Privileged Identity Selection

Administrative identities are identified using the `AssignedRoles` property in the `IdentityInfo` table.

```kql
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| where array_length(AssignedRoles) > 0
```

The query retrieves the most recent available identity record for each Microsoft Entra ID object and selects identities with at least one reported assigned role.

The following identity properties are retained:

| Property | Description |
|---|---|
| `UserId` | Microsoft Entra ID object identifier used to correlate identity information with sign-in activity. |
| `AdminUPN` | User Principal Name of the administrative identity. |
| `Roles` | Reported administrative roles assigned to the identity. |

This approach identifies accounts with reported role assignments rather than relying on administrative account naming conventions.

The presence of an assigned role does not necessarily mean that the identity holds a highly privileged role. The assigned roles should be evaluated separately when determining the potential impact of account compromise.

## Query Logic

The query performs the following operations:

1. Retrieves the most recent identity information for each Microsoft Entra ID object.
2. Identifies identities with reported assigned administrative roles.
3. Retrieves successful interactive sign-ins associated with these identities.
4. Expands the `AuthenticationDetails` field into individual authentication steps.
5. Evaluates whether each authentication step was successful.
6. Classifies authentication methods according to their phishing resistance.
7. Aggregates authentication steps at the individual sign-in level.
8. Aggregates sign-in classifications at the administrative identity level.
9. Correlates authentication results with administrative role information.
10. Calculates phishing-resistant authentication adoption.
11. Assigns an overall authentication finding to each administrative identity.
12. Returns administrative identities with observed weaker authentication activity by default.

## Authentication Method Classification

| Classification | Authentication methods |
|---|---|
| Phishing-resistant | FIDO2 security keys, passkeys, Windows Hello for Business and Platform Credentials |
| Phishable | SMS, phone calls, Microsoft Authenticator notifications, OATH tokens, Temporary Access Pass and email-based authentication |
| Password | Traditional password authentication |
| Certificate | X.509 and certificate-based authentication requiring further validation |
| Previously satisfied | Authentication requirements satisfied through existing authentication claims |
| Unrecognised | Authentication methods not covered by the classification logic |
| Failed step | Authentication steps that did not complete successfully |
| No detail | Authentication steps without usable method information |

Certificate-based authentication is classified separately because the authentication method name alone does not establish whether the certificate configuration satisfies Microsoft's phishing-resistant MFA authentication strength.

Failed authentication steps are not treated as evidence of successful authentication method usage.

## Sign-In Classification

Authentication methods are evaluated collectively at the individual sign-in level before being aggregated per administrative identity.

This prevents a password authentication step used alongside a phishing-resistant authentication method from automatically resulting in a weaker authentication classification.

| Sign-in classification | Description |
|---|---|
| Phishing-resistant | A recognized phishing-resistant authentication method was successfully observed and no higher-priority conflicting classification applied. |
| PR with phishable steps | Both phishing-resistant and phishable authentication steps were successfully observed within the same sign-in. |
| PR with unclassified steps | Phishing-resistant authentication was observed alongside certificate-based or unrecognised authentication methods. |
| Certificate | Certificate-based authentication was observed and requires further validation. |
| Phishable MFA or method | A recognized phishable authentication method was successfully observed. |
| Password only observed | Password authentication was observed without another higher-priority authentication classification. |
| Previously satisfied | Authentication was previously satisfied, preventing reliable identification of the original authentication method from this classification. |
| Unrecognised | A successful authentication method was observed but could not be classified. |
| No usable detail | Insufficient usable authentication information was available. |

## Administrative Identity Findings

Each administrative identity receives an overall finding based on its observed authentication activity.

| Finding | Description |
|---|---|
| Password-only authentication observed | At least one successful sign-in was classified as password-only authentication. |
| Phishable authentication observed | At least one successful sign-in was classified as using a phishable authentication method. |
| PR and phishable steps observed together | At least one sign-in contained both phishing-resistant and phishable authentication steps. |
| Phishing-resistant only observed | Phishing-resistant authentication was observed without separately classified weaker or inconclusive sign-ins. |
| Phishing-resistant observed, incomplete visibility | Phishing-resistant authentication was observed, but additional sign-ins could not be conclusively classified. |
| No observed interactive sign-ins | No successful interactive sign-ins were found during the configured lookback period. |
| Insufficient evidence | Available authentication details do not support a reliable authentication assessment. |

Findings are assigned according to classification precedence. For example, an administrator with both password-only and phishable MFA sign-ins receives the password-only finding.

The individual sign-in counters remain available to provide additional context.

## Output Fields

| Field | Description |
|---|---|
| `AdminUPN` | User Principal Name of the administrative identity. |
| `Roles` | Reported administrative roles assigned to the identity. |
| `Finding` | Overall authentication assessment finding. |
| `TotalSignIns` | Total number of successful interactive sign-ins evaluated. |
| `PRSignIns` | Sign-ins classified as phishing-resistant. |
| `WeakSignIns` | Combined number of phishable and password-only sign-ins. |
| `PasswordOnlySignIns` | Sign-ins classified as password-only authentication. |
| `PhishableSignIns` | Sign-ins classified as using phishable authentication methods. |
| `MixedStepSignIns` | Sign-ins containing both phishing-resistant and phishable authentication steps. |
| `CertificateSignIns` | Sign-ins classified as certificate-based authentication. |
| `PreviouslySatisfiedSignIns` | Sign-ins classified as previously satisfied authentication. |
| `UnknownSignIns` | Sign-ins containing unrecognised methods, conflicting unclassified methods or insufficient usable authentication details. |
| `PRPercentage` | Percentage of evaluated sign-ins classified as phishing-resistant. |
| `MethodCombos` | Up to 100 unique combinations of successfully observed authentication methods. |
| `LastSeen` | Timestamp of the most recent evaluated successful interactive sign-in. |

### Weak Authentication Sign-Ins

The `WeakSignIns` field is calculated as follows:

```text
WeakSignIns = PhishableSignIns + PasswordOnlySignIns
```

This metric identifies sign-ins explicitly classified as using weaker authentication methods.

Sign-ins containing both phishing-resistant and phishable authentication steps are counted separately in `MixedStepSignIns`.

### Phishing-Resistant Authentication Percentage

The `PRPercentage` field is calculated as follows:

```text
PRPercentage = (PRSignIns / TotalSignIns) * 100
```

This metric represents the percentage of evaluated successful interactive sign-ins explicitly classified as phishing-resistant.

Sign-ins containing both phishing-resistant and phishable authentication steps are excluded from the numerator.

For administrative identities without observed successful interactive sign-ins, the percentage is returned as null.

A low percentage does not necessarily indicate that an administrative identity is insufficiently protected, as existing authentication claims may satisfy authentication requirements without generating a new phishing-resistant authentication step.

### Authentication Method Combinations

The `MethodCombos` field provides additional investigative context by retaining combinations of authentication methods observed within individual sign-ins.

Example combinations include:

```text
Password + Mobile app notification
Password + SMS
Password + Previously satisfied
FIDO2 security key
Windows Hello for Business
```

These combinations help distinguish individual authentication methods from authentication flows involving multiple methods.

The combinations are deduplicated and alphabetically sorted. They do not represent the chronological sequence of authentication steps.

## Example Results

The following table contains illustrative results.

| Administrative identity | Assigned role | Total sign-ins | PR sign-ins | Weak sign-ins | Mixed steps | PR percentage |
|---|---|---:|---:|---:|---:|---:|
| admin01 | Global Administrator | 100 | 75 | 25 | 0 | 75% |
| admin02 | Privileged Role Administrator | 50 | 0 | 50 | 0 | 0% |
| admin03 | Security Administrator | 100 | 90 | 0 | 10 | 90% |
| admin04 | Exchange Administrator | 100 | 100 | 0 | 0 | 100% |
| admin05 | Global Administrator | 0 | 0 | 0 | 0 | N/A |

By default, the query returns `admin01`, `admin02` and `admin03` because these identities have observed weaker authentication activity or mixed authentication steps.

The remaining administrative identities become visible when the final filter is removed.

## Usage

### Identify Privileged Identities Using Weaker Authentication

By default, the query applies the following filter:

```kql
| where WeakSignIns > 0 or MixedStepSignIns > 0
```

This returns administrative identities with at least one sign-in classified as weaker authentication or containing both phishing-resistant and phishable authentication steps.

The results are ordered by the number of password-only and phishable sign-ins.

### Complete Administrative Identity Assessment

Remove or comment out the final filter:

```kql
// | where WeakSignIns > 0 or MixedStepSignIns > 0
```

This returns all administrative identities identified through the `IdentityInfo` table, including identities without observed successful interactive sign-ins.

The use of a `leftouter` join ensures that administrative identities are retained even when no corresponding authentication activity is available.

### Summarized Assessment

Replace the final filter with:

```kql
| summarize Users = count() by Finding
| order by Users desc
```

This provides an overview of authentication findings across the identified administrative identity population.

### Identify Password-Only Authentication

Replace the final filter with:

```kql
| where PasswordOnlySignIns > 0
| order by PasswordOnlySignIns desc
```

This identifies administrative identities with successful sign-ins classified as password-only authentication.

These results require further investigation to establish whether MFA was actually absent, previously satisfied or otherwise represented incompletely in the authentication telemetry.

### Identify Administrative Identities Without Observed Phishing-Resistant Authentication

Replace the final filter with:

```kql
| where TotalSignIns > 0
| where PRSignIns == 0 and MixedStepSignIns == 0
| order by WeakSignIns desc
```

This identifies administrative identities without sign-ins classified as phishing-resistant or containing both phishing-resistant and phishable steps.

Phishing-resistant steps combined with unclassified methods may still be included in these results. Review `UnknownSignIns` and `MethodCombos` before drawing conclusions.

### Assess Specific Administrative Roles

To focus on particularly sensitive administrative roles, add a role filter to the `Admins` definition after the `AssignedRoles` check.

```kql
| where AssignedRoles has_any (
    "Global Administrator",
    "Privileged Role Administrator",
    "Conditional Access Administrator",
    "Privileged Authentication Administrator",
    "Authentication Administrator",
    "Security Administrator"
)
```

This restricts the assessment to identities with matching reported role names.

The role list is illustrative and should be adapted to the organization's privileged identity classification and risk model.

## Risk Prioritization

| Finding | Suggested assessment priority |
|---|---|
| Password-only authentication observed | High |
| Phishable authentication observed | High |
| PR and phishable steps observed together | Requires investigation |
| Phishing-resistant observed, incomplete visibility | Requires validation |
| Phishing-resistant only observed | No separately classified weaker authentication observed |
| No observed interactive sign-ins | Insufficient authentication activity |
| Insufficient evidence | Requires additional telemetry or investigation |

These priorities are intended to support security posture assessments and remediation planning. They do not represent confirmed incident severity or evidence of account compromise.

The potential impact of an identity compromise should also be evaluated based on its assigned administrative roles and effective permissions.

## Security Use Cases

- Attack Surface Management (ASM).
- Privileged identity security posture assessments.
- Administrative authentication hardening.
- Phishing-resistant MFA adoption monitoring.
- Privileged Identity Management assessments.
- Conditional Access remediation prioritization.
- Identification of administrative identities using weaker authentication methods.
- Zero Trust maturity assessments.
- Tracking administrative authentication modernization over time.

## Limitations

This query assesses observed authentication activity for administrative identities identified through available identity telemetry.

It does not establish the complete authentication or authorization security posture of an identity.

### Privileged Identity Coverage

The `IdentityInfo.AssignedRoles` property does not independently guarantee complete coverage of privileged identities.

Additional validation may be required for:

- Permanent Microsoft Entra ID role assignments.
- Active Privileged Identity Management (PIM) role assignments.
- Eligible PIM role assignments.
- Roles assigned through role-assignable groups.
- Custom Microsoft Entra ID administrative roles.
- Azure RBAC privileged identities.
- Application-specific administrative permissions.
- Emergency access accounts.
- Administrative identities missing from recent identity telemetry.

The query uses the most recent available identity record within the configured identity lookback period. Administrative identities without a corresponding recent record may be excluded.

### Historical Role Assignments

Authentication activity is correlated with the latest available administrative role information.

The query does not determine whether an administrative role was assigned or active at the exact time of an individual sign-in.

Consequently, authentication activity that occurred before an identity received an administrative role may also be included.

### Authentication Registration

The query does not determine which authentication methods are currently registered or available to an administrative identity.

An administrator exclusively observed using phishing-resistant authentication may still have weaker authentication methods registered.

### Conditional Access Enforcement

The query does not verify whether phishing-resistant authentication is mandatory through Conditional Access authentication strength policies.

Observed phishing-resistant authentication usage should not be interpreted as evidence that weaker authentication methods are blocked.

### Previously Satisfied Authentication

Existing authentication claims may satisfy authentication requirements without exposing the original authentication method.

This can result in incomplete visibility into the authentication strength used during a sign-in.

### Certificate-Based Authentication

Certificate-based authentication requires additional validation to determine whether the certificate configuration satisfies phishing-resistant MFA requirements.

Certificate-only findings are excluded from the default filtered results unless the identity also has separately classified weaker or mixed authentication activity.

### Classification Precedence

Each sign-in is assigned a single classification based on the order of conditions in the `case()` statement.

Consequently, secondary authentication evidence may not always be reflected in the final classification.

For example, a sign-in containing both certificate-based authentication and a phishable method may be classified as certificate-based authentication. Such activity may not appear in the default filtered results.

### Password Authentication

An observed password-only authentication step does not independently establish that MFA was absent, bypassed or not enforced.

Additional authentication requirement and Conditional Access information should be evaluated before concluding that an administrative identity successfully authenticated without MFA.

### Tenant Scope

The query does not explicitly filter sign-ins by matching home and resource tenant identifiers.

Depending on available telemetry and identity correlation, cross-tenant authentication activity may therefore be included.

### Additional Limitations

- Non-interactive sign-ins are excluded.
- Historical authentication methods may no longer be registered or permitted.
- Authentication method names and available telemetry may vary between environments.
- Authentication method mappings should be validated against actual tenant data.
- The default filter excludes administrative identities with exclusively inconclusive authentication activity.
- Service principals and managed identities are outside the intended assessment scope.

## Recommended Assessment Approach

A comprehensive privileged identity authentication assessment should distinguish between four independent measurements.

| Assessment | Objective | Data source |
|---|---|---|
| Privileged identity coverage | Determine which identities hold or are eligible for privileged permissions. | Microsoft Entra ID role assignments, PIM and Azure RBAC |
| Registration | Determine whether administrative identities have registered phishing-resistant authentication methods. | Microsoft Graph authentication method registration reports |
| Adoption | Determine whether administrative identities actively use phishing-resistant authentication methods. | Microsoft Entra ID sign-in logs |
| Enforcement | Determine whether administrative identities are required to use phishing-resistant authentication methods. | Conditional Access and authentication strength policies |

This query primarily addresses the **adoption** component and uses available identity information to establish its administrative identity population.

An administrative identity classified as `Phishing-resistant only observed` should not automatically be considered fully protected against phishing attacks.

## MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1566 | Phishing |
| T1566.002 | Spearphishing Link |
| T1078.004 | Valid Accounts: Cloud Accounts |
| T1621 | Multi-Factor Authentication Request Generation |
| T1098.003 | Account Manipulation: Additional Cloud Roles |

These techniques provide threat context for the assessment.

The query is a proactive security posture assessment and does not directly detect these techniques, account compromise or privilege escalation.

## References

- [Microsoft Entra authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)
- [Microsoft Entra authentication methods](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods)
- [Microsoft Entra sign-in log activity details](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details)
- [Microsoft Sentinel SigninLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft Sentinel IdentityInfo table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo)
- [Microsoft Entra built-in roles and permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure)
- [Microsoft Entra emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)
- [Microsoft Graph user registration details](https://learn.microsoft.com/en-us/graph/api/resources/userregistrationdetails)

```kql
let Lookback = 30d;
let Admins = IdentityInfo
    | where TimeGenerated > ago(14d)
    | where isnotempty(AccountObjectId)
    | summarize arg_max(TimeGenerated, *) by AccountObjectId
    | where array_length(AssignedRoles) > 0
    | project
        UserId = AccountObjectId,
        AdminUPN = AccountUpn,
        Roles = AssignedRoles;
let AdminSignIns = SigninLogs
    | where TimeGenerated > ago(Lookback)
    | where ResultType == "0"
    | where IsInteractive == true
    | where UserId in (Admins | project UserId)
    | extend AuthDetails = todynamic(AuthenticationDetails)
    | extend AuthDetails = iff(
        coalesce(array_length(AuthDetails), 0) == 0,
        dynamic([{}]),
        AuthDetails)
    | mv-expand AuthDetail = AuthDetails
    | extend
        Method = tostring(AuthDetail.authenticationMethod),
        Succeeded = tostring(AuthDetail.succeeded) =~ "true"
    | extend MethodCategory = case(
        isempty(Method), "No detail",
        not(Succeeded), "Failed step",
        Method =~ "Previously satisfied",
            "Previously satisfied",
        Method has_any ("FIDO2", "Passkey")
            or Method contains "Windows Hello"
            or Method contains "Platform Credential",
            "Phishing-resistant",
        Method contains "X.509"
            or Method contains "Certificate",
            "Certificate",
        Method =~ "Password", "Password",
        Method has_any (
            "SMS", "Text message", "Phone",
            "Voice", "Mobile app", "OATH",
            "Temporary Access Pass", "Email"),
            "Phishable",
        "Unrecognised")
    | summarize
        HasPR = countif(MethodCategory == "Phishing-resistant") > 0,
        HasPassword = countif(MethodCategory == "Password") > 0,
        HasPhishable = countif(MethodCategory == "Phishable") > 0,
        HasCert = countif(MethodCategory == "Certificate") > 0,
        HasPreviouslySatisfied = countif(MethodCategory == "Previously satisfied") > 0,
        HasUnrecognised = countif(MethodCategory == "Unrecognised") > 0,
        MethodCombo = strcat_array(
            array_sort_asc(
                make_set_if(Method, Succeeded and isnotempty(Method))
            ), " + "),
        SignInTime = max(TimeGenerated)
        by UserId, Id
    | extend SignInCategory = case(
        HasPR and HasPhishable, "PR with phishable steps",
        HasPR and (HasUnrecognised or HasCert), "PR with unclassified steps",
        HasPR, "Phishing-resistant",
        HasCert, "Certificate",
        HasPhishable, "Phishable MFA or method",
        HasUnrecognised, "Unrecognised",
        HasPreviouslySatisfied, "Previously satisfied",
        HasPassword, "Password only observed",
        "No usable detail")
    | summarize
        TotalSignIns = count(),
        PRSignIns = countif(SignInCategory == "Phishing-resistant"),
        MixedStepSignIns = countif(SignInCategory == "PR with phishable steps"),
        PhishableSignIns = countif(SignInCategory == "Phishable MFA or method"),
        PasswordOnlySignIns = countif(SignInCategory == "Password only observed"),
        CertificateSignIns = countif(SignInCategory == "Certificate"),
        PreviouslySatisfiedSignIns = countif(SignInCategory == "Previously satisfied"),
        UnknownSignIns = countif(SignInCategory in (
            "Unrecognised",
            "PR with unclassified steps",
            "No usable detail")),
        MethodCombos = make_set(MethodCombo, 100),
        LastSeen = max(SignInTime)
        by UserId;
Admins
| join kind=leftouter AdminSignIns on UserId
| extend
    TotalSignIns = coalesce(TotalSignIns, 0),
    PRSignIns = coalesce(PRSignIns, 0),
    MixedStepSignIns = coalesce(MixedStepSignIns, 0),
    PhishableSignIns = coalesce(PhishableSignIns, 0),
    PasswordOnlySignIns = coalesce(PasswordOnlySignIns, 0),
    CertificateSignIns = coalesce(CertificateSignIns, 0),
    PreviouslySatisfiedSignIns = coalesce(PreviouslySatisfiedSignIns, 0),
    UnknownSignIns = coalesce(UnknownSignIns, 0)
| extend
    WeakSignIns = PhishableSignIns + PasswordOnlySignIns,
    InconclusiveSignIns = CertificateSignIns
        + PreviouslySatisfiedSignIns
        + UnknownSignIns
| extend Finding = case(
    TotalSignIns == 0,
        "No observed interactive sign-ins",
    PasswordOnlySignIns > 0,
        "Password-only authentication observed",
    PhishableSignIns > 0,
        "Phishable authentication observed",
    MixedStepSignIns > 0,
        "PR and phishable steps observed together",
    PRSignIns > 0 and InconclusiveSignIns == 0,
        "Phishing-resistant only observed",
    PRSignIns > 0,
        "Phishing-resistant observed, incomplete visibility",
    "Insufficient evidence")
| extend PRPercentage = iff(
    TotalSignIns > 0,
    round(100.0 * PRSignIns / TotalSignIns, 1),
    real(null))
| project
    AdminUPN,
    Roles,
    Finding,
    TotalSignIns,
    PRSignIns,
    WeakSignIns,
    PasswordOnlySignIns,
    PhishableSignIns,
    MixedStepSignIns,
    CertificateSignIns,
    PreviouslySatisfiedSignIns,
    UnknownSignIns,
    PRPercentage,
    MethodCombos,
    LastSeen
| order by PasswordOnlySignIns desc, PhishableSignIns desc
| where WeakSignIns > 0 or MixedStepSignIns > 0 // Remove to see a complete summary
```
