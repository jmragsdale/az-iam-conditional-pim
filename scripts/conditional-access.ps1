# Conditional Access policies live in Entra ID (tenant scope), not Bicep RG scope.
# This script provisions the four baseline CA policies via Microsoft Graph.
# Review thoroughly in report-only mode before enabling in production.

#Requires -Modules Microsoft.Graph.Identity.SignIns

Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess","Application.Read.All"

# Replace with your break-glass account object IDs (excluded from CA).
$breakGlassObjectIds = @(
    "00000000-0000-0000-0000-000000000000"
)

# 1. Require MFA for all users (start in reportOnly).
$mfaPolicy = @{
    displayName = "CA001: Require MFA for all users"
    state       = "enabledForReportingButNotEnforced"
    conditions  = @{
        users        = @{ includeUsers = @("All"); excludeUsers = $breakGlassObjectIds }
        applications = @{ includeApplications = @("All") }
        clientAppTypes = @("all")
    }
    grantControls = @{
        operator        = "OR"
        builtInControls = @("mfa")
    }
}

# 2. Block legacy authentication (no MFA support, common credential-stuffing target).
$legacyPolicy = @{
    displayName = "CA002: Block legacy authentication"
    state       = "enabledForReportingButNotEnforced"
    conditions  = @{
        users        = @{ includeUsers = @("All"); excludeUsers = $breakGlassObjectIds }
        applications = @{ includeApplications = @("All") }
        clientAppTypes = @("exchangeActiveSync","other")
    }
    grantControls = @{
        operator        = "OR"
        builtInControls = @("block")
    }
}

# 3. Require compliant device for admin roles.
$compliantDevicePolicy = @{
    displayName = "CA003: Compliant device for admin portal access"
    state       = "enabledForReportingButNotEnforced"
    conditions  = @{
        users        = @{ includeRoles = @("62e90394-69f5-4237-9190-012177145e10") }   # Global Admin role template
        applications = @{ includeApplications = @("797f4846-ba00-4fd7-ba43-dac1f8f63013") } # Azure Portal
        clientAppTypes = @("all")
    }
    grantControls = @{
        operator        = "AND"
        builtInControls = @("compliantDevice","mfa")
    }
}

# 4. Block high sign-in risk; require MFA on medium risk.
$riskPolicy = @{
    displayName = "CA004: Sign-in risk - block high, MFA medium"
    state       = "enabledForReportingButNotEnforced"
    conditions  = @{
        users        = @{ includeUsers = @("All"); excludeUsers = $breakGlassObjectIds }
        applications = @{ includeApplications = @("All") }
        signInRiskLevels = @("high","medium")
        clientAppTypes = @("all")
    }
    grantControls = @{
        operator        = "OR"
        builtInControls = @("mfa")
    }
}

foreach ($p in @($mfaPolicy,$legacyPolicy,$compliantDevicePolicy,$riskPolicy)) {
    New-MgIdentityConditionalAccessPolicy -BodyParameter $p
    Write-Output "Created (report-only): $($p.displayName)"
}

Write-Output "`nAll policies created in REPORT-ONLY. Monitor sign-in logs for 1-2 weeks before enabling."
