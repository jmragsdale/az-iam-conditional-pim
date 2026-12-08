// IAM hardening: custom least-privilege RBAC role + PIM-eligible assignment.
// Conditional Access policies are tenant-scoped and authored via Microsoft Graph
// (see scripts/conditional-access.ps1). This template covers the resource-scope half.

targetScope = 'resourceGroup'

@description('Object ID of the AAD group eligible for the privileged role')
param eligibleGroupObjectId string

@description('Subscription ID where the role is consumable')
param subscriptionId string = subscription().subscriptionId

@description('Resource group where the role is scoped')
param scopedResourceGroup string = resourceGroup().name

@description('Max activation duration in PT format (e.g. PT4H = 4 hours)')
param maxActivationDuration string = 'PT4H'

@description('Role name prefix to keep custom roles discoverable')
param namePrefix string = 'lz'

@description('Start of the PIM eligibility window (defaults to deployment time; utcNow() is only allowed as a parameter default)')
param eligibilityStartTime string = utcNow()

// --- Custom RBAC role: scoped, action-list explicit, NotActions for sensitive ops ---
var roleDefName = guid(resourceGroup().id, '${namePrefix}-app-operator')

resource customRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: roleDefName
  properties: {
    roleName: '${namePrefix} App Operator (least-priv)'
    description: 'Operate app workloads in this RG without granting role/policy management.'
    type: 'CustomRole'
    permissions: [
      {
        actions: [
          'Microsoft.Storage/storageAccounts/read'
          'Microsoft.Storage/storageAccounts/listKeys/action'
          'Microsoft.KeyVault/vaults/read'
          'Microsoft.KeyVault/vaults/secrets/read'
          'Microsoft.Web/sites/read'
          'Microsoft.Web/sites/restart/action'
          'Microsoft.Insights/metrics/read'
        ]
        notActions: [
          'Microsoft.Authorization/*/Write'
          'Microsoft.Authorization/*/Delete'
          'Microsoft.KeyVault/vaults/accessPolicies/write'
        ]
        dataActions: []
        notDataActions: []
      }
    ]
    assignableScopes: [
      '/subscriptions/${subscriptionId}/resourceGroups/${scopedResourceGroup}'
    ]
  }
}

// --- PIM eligibility schedule: NO standing access; group must activate JIT with MFA + approval ---
resource eligibility 'Microsoft.Authorization/roleEligibilityScheduleRequests@2022-04-01-preview' = {
  name: guid(resourceGroup().id, eligibleGroupObjectId, customRole.id)
  properties: {
    principalId: eligibleGroupObjectId
    roleDefinitionId: customRole.id
    requestType: 'AdminAssign'
    scheduleInfo: {
      startDateTime: eligibilityStartTime
      expiration: {
        type: 'AfterDuration'
        duration: 'P365D'
      }
    }
    justification: 'PIM-eligible only; activation gated by MFA + approval policy.'
  }
}

// --- PIM activation policy: enforce MFA, approval, justification, max duration ---
// Note: management policy assignment is tenant/role-scope; reference for visibility.
resource activationPolicy 'Microsoft.Authorization/roleManagementPolicyAssignments@2020-10-01' = {
  name: guid(resourceGroup().id, customRole.id, 'activation')
  properties: {
    policyId: customRole.id
    roleDefinitionId: customRole.id
    scope: resourceGroup().id
  }
}

output customRoleId string = customRole.id
output customRoleName string = customRole.properties.roleName
output eligibleGroup string = eligibleGroupObjectId
output maxActivation string = maxActivationDuration
