// Stateless Azure Container Apps Express deployment for Agent GitHub Guard.
// No VNet, no Private Endpoints, no Front Door, no Secret volumes.
// Blob Storage and Key Vault are isolated behind an Enforced Network Security Perimeter
// that admits managed identities from this subscription plus Entra RBAC.

@description('Azure region for all resources (must support ACA Express and Network Security Perimeter).')
param location string = resourceGroup().location

@minLength(2)
@maxLength(16)
@description('Short lowercase prefix used for naming the ACA Express environment, app, identity, and NSP.')
param namePrefix string = 'github-guard'

@description('Unified GHCR container image reference (for example ghcr.io/tkubica12/agent-github-guard:v0.2.0).')
param containerImage string = 'ghcr.io/tkubica12/agent-github-guard:latest'

@description('Private Blob container name used for atomic ETag-CAS trust and write-lease state.')
param stateContainerName string = 'guard-state'

@description('Key Vault secret name storing the base64-encoded GitHub App PEM private key.')
param githubAppPrivateKeySecretName string = 'github-app-private-key'

@secure()
@description('Optional base64-encoded GitHub App PEM private key to seed into Key Vault during deployment. Leave empty when the secret already exists.')
param githubAppPrivateKeyBase64 string = ''

@minLength(1)
@description('Single GitHub user or organization allowed by Agent GitHub Guard.')
param githubAllowedOwner string

@minValue(1)
@description('Numeric GitHub App ID.')
param githubAppId int

@minValue(1)
@description('Numeric GitHub App installation ID for githubAllowedOwner.')
param githubInstallationId int

@minValue(1)
@maxValue(24)
@description('Maximum write-grant duration in hours (1..24).')
param githubMaxGrantHours int = 24

@description('Comma-separated default read-only GitHub App permissions (must include contents and metadata).')
param githubReadPermissions string = 'contents,metadata,issues,pull_requests,actions'

@description('Enable read-only Bearer injection for https://api.githubcopilot.com/mcp/readonly.')
param enableCopilotMcpReadonly bool = false

@minLength(1)
@description('HTTPS origin of the Agent Approval Kit service (for example https://approvals.example.org).')
param approvalOrigin string

@description('Approval Kit audience identifier for this guard instance.')
param approvalAudience string = 'github-guard'

@description('Approval Kit app identifier for this guard instance.')
param approvalAppId string = 'github-guard'

@description('Approval Kit owner identifier.')
param approvalOwner string = 'owner'

@minLength(1)
@description('Google OAuth client ID used for owner passkey enrollment.')
param approvalGoogleClientId string

@minLength(1)
@description('Verified owner email address expected in Google ID tokens during enrollment.')
param approvalOwnerEmail string

@minLength(1)
@description('Entra ID resource / Application ID URI of Agent Approval Kit (for example api://<guid>).')
param approvalApiResource string

@description('Entra ID tenant GUID used to validate inbound v2.0 app-only JWTs.')
param entraTenantId string = subscription().tenantId

@minLength(1)
@description('Entra ID Application ID URI or client GUID of Agent GitHub Guard (for example api://<guid>).')
param entraAudience string

@minLength(1)
@description('Comma-separated Entra principal object IDs permitted to call agent routes.')
param entraAgentObjectIds string

@minLength(1)
@description('Comma-separated Entra principal object IDs permitted to call /api/egress/github.')
param entraEgressObjectIds string

@minLength(1)
@description('Comma-separated Entra principal object IDs permitted to call /api/owner_enrollment (must be disjoint from agent and egress).')
param entraEnrollmentObjectIds string

var suffix = uniqueString(resourceGroup().id, namePrefix)
var storageAccountName = 'stghg${suffix}'
var keyVaultName = 'kv-ghg-${suffix}'
var storageBlobDataContributorRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions',
  'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
)
var keyVaultSecretsUserRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions',
  '4633458b-17de-408a-b874-0445c86b69e6'
)

resource appIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-id'
  location: location
}

resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    accessTier: 'Hot'
    publicNetworkAccess: 'SecuredByPerimeter'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowCrossTenantReplication: false
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

resource stateContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: stateContainerName
  properties: {
    publicAccess: 'None'
  }
}

resource storageBlobContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(stateContainer.id, appIdentity.id, storageBlobDataContributorRoleId)
  scope: stateContainer
  properties: {
    principalId: appIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: storageBlobDataContributorRoleId
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2024-11-01' = {
  name: keyVaultName
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    publicNetworkAccess: 'SecuredByPerimeter'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }
}

resource githubAppPrivateKeySecret 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = if (!empty(githubAppPrivateKeyBase64)) {
  parent: keyVault
  name: githubAppPrivateKeySecretName
  properties: {
    value: githubAppPrivateKeyBase64
  }
}

resource keyVaultSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, appIdentity.id, keyVaultSecretsUserRoleId)
  scope: keyVault
  properties: {
    principalId: appIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: keyVaultSecretsUserRoleId
  }
}

resource perimeter 'Microsoft.Network/networkSecurityPerimeters@2024-07-01' = {
  name: '${namePrefix}-nsp'
  location: location
  properties: {}
}

resource perimeterProfile 'Microsoft.Network/networkSecurityPerimeters/profiles@2024-07-01' = {
  parent: perimeter
  name: 'guard-data'
  properties: {}
}

resource subscriptionInboundRule 'Microsoft.Network/networkSecurityPerimeters/profiles/accessRules@2024-07-01' = {
  parent: perimeterProfile
  name: 'subscription-identities'
  properties: {
    direction: 'Inbound'
    subscriptions: [
      {
        id: subscription().id
      }
    ]
  }
}

resource storageAssociation 'Microsoft.Network/networkSecurityPerimeters/resourceAssociations@2024-07-01' = {
  parent: perimeter
  name: 'storage'
  properties: {
    accessMode: 'Enforced'
    privateLinkResource: {
      id: storage.id
    }
    profile: {
      id: perimeterProfile.id
    }
  }
  dependsOn: [
    subscriptionInboundRule
  ]
}

resource keyVaultAssociation 'Microsoft.Network/networkSecurityPerimeters/resourceAssociations@2024-07-01' = {
  parent: perimeter
  name: 'keyvault'
  properties: {
    accessMode: 'Enforced'
    privateLinkResource: {
      id: keyVault.id
    }
    profile: {
      id: perimeterProfile.id
    }
  }
  dependsOn: [
    subscriptionInboundRule
  ]
}

resource expressEnvironment 'Microsoft.App/managedEnvironments@2026-03-02-preview' = {
  name: '${namePrefix}-env'
  location: location
  properties: {
    environmentMode: 'Express'
    publicNetworkAccess: 'Enabled'
  }
}

resource containerApp 'Microsoft.App/containerApps@2026-03-02-preview' = {
  name: '${namePrefix}-app'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${appIdentity.id}': {}
    }
  }
  properties: {
    environmentId: expressEnvironment.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
      }
      secrets: [
        {
          name: 'github-app-private-key'
          keyVaultUrl: '${keyVault.properties.vaultUri}secrets/${githubAppPrivateKeySecretName}'
          identity: appIdentity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'github-guard'
          image: containerImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'GITHUB_GUARD_MODE'
              value: 'azure'
            }
            {
              name: 'GITHUB_GUARD_BIND'
              value: '0.0.0.0'
            }
            {
              name: 'GITHUB_GUARD_PORT'
              value: '8080'
            }
            {
              name: 'AZURE_CLIENT_ID'
              value: appIdentity.properties.clientId
            }
            {
              name: 'GUARD_STORE_BLOB_URL'
              value: '${storage.properties.primaryEndpoints.blob}${stateContainer.name}'
            }
            {
              name: 'GITHUB_ALLOWED_OWNER'
              value: githubAllowedOwner
            }
            {
              name: 'GITHUB_APP_ID'
              value: string(githubAppId)
            }
            {
              name: 'GITHUB_INSTALLATION_ID'
              value: string(githubInstallationId)
            }
            {
              name: 'GITHUB_APP_PRIVATE_KEY_BASE64'
              secretRef: 'github-app-private-key'
            }
            {
              name: 'GITHUB_MAX_GRANT_HOURS'
              value: string(githubMaxGrantHours)
            }
            {
              name: 'GITHUB_READ_PERMISSIONS'
              value: githubReadPermissions
            }
            {
              name: 'GITHUB_ENABLE_COPILOT_MCP_READONLY'
              value: enableCopilotMcpReadonly ? 'true' : 'false'
            }
            {
              name: 'APPROVAL_ORIGIN'
              value: approvalOrigin
            }
            {
              name: 'APPROVAL_AUDIENCE'
              value: approvalAudience
            }
            {
              name: 'APPROVAL_APP_ID'
              value: approvalAppId
            }
            {
              name: 'APPROVAL_OWNER'
              value: approvalOwner
            }
            {
              name: 'APPROVAL_GOOGLE_CLIENT_ID'
              value: approvalGoogleClientId
            }
            {
              name: 'APPROVAL_OWNER_EMAIL'
              value: approvalOwnerEmail
            }
            {
              name: 'APPROVAL_API_RESOURCE'
              value: approvalApiResource
            }
            {
              name: 'ENTRA_TENANT_ID'
              value: entraTenantId
            }
            {
              name: 'ENTRA_AUDIENCE'
              value: entraAudience
            }
            {
              name: 'ENTRA_AGENT_OBJECT_IDS'
              value: entraAgentObjectIds
            }
            {
              name: 'ENTRA_EGRESS_OBJECT_IDS'
              value: entraEgressObjectIds
            }
            {
              name: 'ENTRA_ENROLLMENT_OBJECT_IDS'
              value: entraEnrollmentObjectIds
            }
          ]
          probes: [
            {
              type: 'Readiness'
              httpGet: {
                path: '/api/healthz'
                port: 8080
              }
              initialDelaySeconds: 2
              periodSeconds: 10
              timeoutSeconds: 3
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/api/healthz'
                port: 8080
              }
              initialDelaySeconds: 10
              periodSeconds: 30
              timeoutSeconds: 3
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 4
        rules: [
          {
            name: 'http'
            http: {
              metadata: {
                concurrentRequests: '30'
              }
            }
          }
        ]
      }
    }
  }
  dependsOn: [
    storageBlobContributor
    keyVaultSecretsUser
    storageAssociation
    keyVaultAssociation
    githubAppPrivateKeySecret
  ]
}

output appUrl string = 'https://${containerApp.properties.configuration.ingress.fqdn}'
output appFqdn string = containerApp.properties.configuration.ingress.fqdn
output containerAppId string = containerApp.id
output environmentId string = expressEnvironment.id
output identityId string = appIdentity.id
output identityClientId string = appIdentity.properties.clientId
output identityPrincipalId string = appIdentity.properties.principalId
output storageBlobUrl string = '${storage.properties.primaryEndpoints.blob}${stateContainer.name}'
output keyVaultUri string = keyVault.properties.vaultUri
output perimeterId string = perimeter.id
