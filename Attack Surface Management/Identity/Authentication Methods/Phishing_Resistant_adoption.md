# Phishing-Resistant Authentication Adoption Assessment

## Overview

This KQL query assesses the adoption of phishing-resistant authentication across Microsoft Entra ID users by analyzing successful interactive sign-ins over the previous 90 days.

The query evaluates individual authentication steps within each sign-in before aggregating the results at the user level. This prevents individual authentication steps, such as a password used alongside a phishing-resistant authentication method, from automatically resulting in an incorrect user classification.

The objective is to identify users who actively use phishing-resistant authentication, users who continue to use phishable authentication methods, and users for whom insufficient authentication evidence is available.

## Data Sources

| Table | Description |
|---|---|
| `SigninLogs` | Microsoft Entra ID interactive sign-in logs containing authentication methods, authentication results and user identity information. |

## Requirements

- Microsoft Sentinel or a Log Analytics workspace containing Microsoft Entra ID sign-in logs.
- Microsoft Entra ID sign-in log ingestion enabled.
- Sufficient log retention to cover the configured lookback period.
- Read access to the `SigninLogs` table.

## Configuration

The default lookback period is 90 days and can be modified using the following parameter:

```kql
let Lookback = 90d;
```

A longer lookback period increases the likelihood of observing authentication methods that are used infrequently. However, historical authentication activity may not reflect the user's current authentication configuration.

## Query Logic

The query performs the following operations:

1. Retrieves successful interactive sign-ins within the configured lookback period.
2. Restricts the assessment to sign-ins where the home tenant matches the resource tenant.
3. Expands the `AuthenticationDetails` field into individual authentication steps.
4. Evaluates whether each authentication step was successful.
5. Classifies authentication methods according to their phishing resistance.
6. Aggregates authentication steps at the individual sign-in level.
7. Aggregates sign-in classifications at the user level.
8. Calculates phishing-resistant authentication adoption and classification visibility.
9. Categorizes users based on their observed authentication activity.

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

## User Classification

Each user is assigned a category based on their observed authentication activity during the configured lookback period.

| Category | Description |
|---|---|
| Phishing-resistant only observed | Phishing-resistant sign-ins were observed without separately classified weaker or inconclusive sign-ins. |
| Mixed: phishing-resistant and phishable observed | Both phishing-resistant and weaker authentication sign-ins were observed. |
| PR and phishable steps observed together | Phishing-resistant and phishable authentication steps were observed within the same sign-in. |
| Phishing-resistant observed, incomplete visibility | Phishing-resistant authentication was observed, but other sign-ins could not be conclusively classified. |
| Phishable only observed | Weaker authentication was observed without classified phishing-resistant or inconclusive sign-ins. |
| Phishable observed, incomplete visibility | Weaker authentication was observed alongside inconclusive authentication activity. |
| Certificate observed, verify strength | Certificate-based authentication was observed and requires further validation. |
| Insufficient evidence | Available authentication details do not support a reliable user classification. |

These classifications describe observed authentication activity and should not be interpreted as confirmation of Conditional Access enforcement or authentication method availability.

## Output Fields

The query provides the following fields when executed in per-user mode.

| Field | Description |
|---|---|
| `UPN` | User Principal Name of the assessed identity. |
| `UserId` | Microsoft Entra ID object identifier. |
| `Category` | Overall user authentication classification. |
| `TotalSignIns` | Total number of successful interactive sign-ins evaluated. |
| `PRSignIns` | Sign-ins classified as phishing-resistant. |
| `MixedStepSignIns` | Sign-ins containing both phishing-resistant and phishable authentication steps. |
| `PhishableSignIns` | Sign-ins classified as phishable. |
| `PasswordOnlySignIns` | Sign-ins where password authentication was the only classified successful method. |
| `CertSignIns` | Sign-ins classified as certificate-based authentication. |
| `PreviouslySatisfiedSignIns` | Sign-ins classified as previously satisfied authentication. |
| `UnrecognisedSignIns` | Sign-ins classified as containing unrecognised authentication methods. |
| `NoDetailSignIns` | Sign-ins without sufficient usable authentication details. |
| `PRPercentage` | Percentage of evaluated sign-ins classified as phishing-resistant. |
| `VisibilityPercentage` | Percentage of evaluated sign-ins not assigned to an inconclusive classification. |
| `MethodCombos` | Up to 100 unique combinations of successfully observed authentication methods. |
| `LastSeen` | Timestamp of the most recent evaluated successful interactive sign-in. |

### Phishing-Resistant Authentication Percentage

The `PRPercentage` field is calculated as follows:

```text
PRPercentage = (PRSignIns / TotalSignIns) * 100
```

This metric represents the percentage of successful interactive sign-ins explicitly classified as phishing-resistant.

Sign-ins containing both phishing-resistant and phishable authentication steps are excluded from the numerator.

A low percentage does not necessarily indicate that a user is insufficiently protected, as existing authentication claims may satisfy authentication requirements without generating a new phishing-resistant authentication step.

### Authentication Visibility Percentage

The `VisibilityPercentage` field is calculated as follows:

```text
VisibilityPercentage =
    ((TotalSignIns - InconclusiveSignIns) / TotalSignIns) * 100
```

Inconclusive sign-ins include sign-ins classified as:

- Certificate-based authentication.
- Previously satisfied authentication.
- Unrecognised authentication.
- No usable authentication details.

This metric provides an indication of how much authentication activity could be classified using the available telemetry and classification logic. It is not a measure of log completeness or authentication security.

## Example Results

The following table contains illustrative results.

| User | Total sign-ins | PR sign-ins | Weak sign-ins | Inconclusive sign-ins | PR percentage | Visibility |
|---|---:|---:|---:|---:|---:|---:|
| User A | 100 | 100 | 0 | 0 | 100% | 100% |
| User B | 100 | 75 | 25 | 0 | 75% | 100% |
| User C | 100 | 75 | 0 | 25 | 75% | 75% |
| User D | 100 | 0 | 100 | 0 | 0% | 100% |
| User E | 100 | 0 | 0 | 100 | 0% | 0% |

Although User B and User C have identical phishing-resistant authentication percentages, their observed authentication activity differs significantly.

User B has successfully used weaker authentication methods, whereas User C has no observed weaker authentication activity but has incomplete classification visibility.

This distinction is important when assessing authentication adoption and prioritizing remediation.

## Usage

### Summarized Assessment

By default, the query returns the number of users within each authentication category.

```kql
| summarize Users = count() by Category
```

This output is suitable for security posture assessments, authentication adoption reporting and tracking the migration towards phishing-resistant authentication.

### Per-User Assessment

Remove or comment out the final `summarize` statement to retrieve individual user results.

```kql
// | summarize Users = count() by Category
```

The per-user results provide additional information about authentication method combinations, sign-in counts and classification visibility.

### Identify Users with Weaker Authentication Activity

Replace the final `summarize` statement with:

```kql
| where PhishableSignIns > 0
    or PasswordOnlySignIns > 0
    or MixedStepSignIns > 0
```

This returns users with observed weaker authentication activity or sign-ins containing both phishing-resistant and phishable authentication steps.

### Identify Users with Incomplete Authentication Visibility

```kql
| where VisibilityPercentage < 100
| order by VisibilityPercentage asc
```

This identifies users whose authentication activity could not be fully classified.

## Security Use Cases

- Attack Surface Management (ASM).
- Microsoft Entra ID security posture assessments.
- Phishing-resistant MFA adoption monitoring.
- Identification of users continuing to use weaker authentication methods.
- Authentication modernization assessments.
- Conditional Access remediation prioritization.
- Tracking authentication adoption over time.

## Limitations

This query assesses observed authentication activity rather than the complete authentication security posture of an identity.

The following limitations should be considered:

- **Authentication registration:** The query does not determine which authentication methods are registered or available to a user.
- **Conditional Access enforcement:** The query does not verify whether phishing-resistant authentication is mandatory.
- **Existing authentication claims:** Previously satisfied authentication requirements may obscure the original authentication method.
- **Certificate-based authentication:** Certificate strength cannot reliably be established from the authentication method name alone.
- **Inactive users:** Users without successful interactive sign-ins during the lookback period are not included.
- **Non-interactive sign-ins:** Token refreshes and other non-interactive authentication activity are excluded.
- **Tenant scope:** Matching home and resource tenant identifiers does not necessarily identify every internal employee or exclude every external identity scenario.
- **Historical activity:** Authentication methods observed during the lookback period may no longer be registered or permitted.
- **Method classification:** Authentication method names and available telemetry may vary. Classification mappings should be validated against actual tenant data.
- **Classification precedence:** Sign-ins containing multiple authentication method categories are assigned a single classification. Some secondary authentication steps may therefore not be reflected in the final category.
- **Password authentication:** An observed password-only authentication step does not independently prove that MFA was absent or bypassed.

## Recommended Assessment Approach

A comprehensive phishing-resistant authentication assessment should distinguish between three independent measurements.

| Assessment | Objective | Data source |
|---|---|---|
| Registration | Determine whether users have registered phishing-resistant authentication methods. | Microsoft Graph authentication method registration reports |
| Adoption | Determine whether users actively use phishing-resistant authentication methods. | Microsoft Entra ID sign-in logs |
| Enforcement | Determine whether users are required to use phishing-resistant authentication methods. | Conditional Access and authentication strength policies |

This query addresses the **adoption** component.

A user classified as `Phishing-resistant only observed` should not automatically be considered fully protected against phishing attacks, as weaker authentication methods may remain available or permitted.

## MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1566 | Phishing |
| T1566.002 | Spearphishing Link |
| T1078.004 | Valid Accounts: Cloud Accounts |
| T1621 | Multi-Factor Authentication Request Generation |

These techniques provide threat context for the assessment. The query is a proactive security posture assessment and does not directly detect these techniques.

## References

- [Microsoft Entra authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)
- [Microsoft Entra authentication methods](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods)
- [Microsoft Entra sign-in log activity details](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details)
- [Microsoft Sentinel SigninLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft Entra authentication methods activity reporting](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity)
- [Microsoft Graph user registration details](https://learn.microsoft.com/en-us/graph/api/resources/userregistrationdetails)

```kql
let Lookback = 90d;
SigninLogs
| where TimeGenerated > ago(Lookback)
| where ResultType == "0"
| where IsInteractive == true
| where HomeTenantId == ResourceTenantId
| where isnotempty(UserId)
| extend AuthDetails = todynamic(AuthenticationDetails)
| extend AuthDetails = iff(
    coalesce(array_length(AuthDetails), 0) == 0,
    dynamic([{}]),
    AuthDetails)
| mv-expand AuthDetail = AuthDetails
| extend
    Method = tostring(AuthDetail.authenticationMethod),
    MethodDetail = tostring(AuthDetail.authenticationMethodDetail),
    Succeeded = tostring(AuthDetail.succeeded) =~ "true"
| extend MethodCategory = case(
    isempty(Method), "No detail",
    not(Succeeded), "Failed step",
    Method =~ "Previously satisfied", "Previously satisfied",
    Method has_any ("FIDO2", "Passkey")
        or Method contains "Windows Hello"
        or Method contains "Platform Credential",
        "Phishing-resistant",
    Method contains "X.509"
        or Method contains "Certificate",
        "Certificate",
    Method =~ "Password", "Password",
    Method has_any (
        "SMS", "Text message", "Phone", "Voice",
        "Mobile app", "OATH", "Temporary Access Pass",
        "Email"),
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
    UPN = take_any(UserPrincipalName),
    SignInTime = max(TimeGenerated)
    by UserId, Id
| extend SignInCategory = case(
    HasPR and HasPhishable, "PR and phishable steps",
    HasPR and HasUnrecognised, "PR with unrecognised steps",
    HasPR, "Phishing-resistant",
    HasCert, "Certificate",
    HasPhishable, "Phishable",
    HasPreviouslySatisfied, "Previously satisfied",
    HasUnrecognised, "Unrecognised",
    HasPassword, "Password only",
    "No usable detail")
| summarize
    TotalSignIns = count(),
    PRSignIns = countif(SignInCategory == "Phishing-resistant"),
    MixedStepSignIns = countif(SignInCategory == "PR and phishable steps"),
    PhishableSignIns = countif(SignInCategory == "Phishable"),
    PasswordOnlySignIns = countif(SignInCategory == "Password only"),
    CertSignIns = countif(SignInCategory == "Certificate"),
    PreviouslySatisfiedSignIns = countif(SignInCategory == "Previously satisfied"),
    UnrecognisedSignIns = countif(SignInCategory in (
        "Unrecognised", "PR with unrecognised steps")),
    NoDetailSignIns = countif(SignInCategory == "No usable detail"),
    MethodCombos = make_set(MethodCombo, 100),
    LastSeen = max(SignInTime),
    UPN = take_any(UPN)
    by UserId
| extend
    WeakSignIns = PhishableSignIns + PasswordOnlySignIns,
    InconclusiveSignIns = CertSignIns
        + PreviouslySatisfiedSignIns
        + UnrecognisedSignIns
        + NoDetailSignIns
| extend Category = case(
    MixedStepSignIns > 0,
        "PR and phishable steps observed together",
    PRSignIns > 0 and WeakSignIns > 0,
        "Mixed: phishing-resistant and phishable observed",
    PRSignIns > 0 and InconclusiveSignIns == 0,
        "Phishing-resistant only observed",
    PRSignIns > 0,
        "Phishing-resistant observed, incomplete visibility",
    WeakSignIns > 0 and InconclusiveSignIns == 0,
        "Phishable only observed",
    WeakSignIns > 0,
        "Phishable observed, incomplete visibility",
    CertSignIns > 0,
        "Certificate observed, verify strength",
    "Insufficient evidence")
| extend
    PRPercentage = round(
        100.0 * PRSignIns / TotalSignIns, 1),
    VisibilityPercentage = round(
        100.0 * (TotalSignIns - InconclusiveSignIns)
        / TotalSignIns, 1)
| project
    UPN,
    UserId,
    Category,
    TotalSignIns,
    PRSignIns,
    MixedStepSignIns,
    PhishableSignIns,
    PasswordOnlySignIns,
    CertSignIns,
    PreviouslySatisfiedSignIns,
    UnrecognisedSignIns,
    NoDetailSignIns,
    PRPercentage,
    VisibilityPercentage,
    MethodCombos,
    LastSeen
| order by PRPercentage asc
| summarize Users = count() by Category //Remove to see on a per user basis
```

