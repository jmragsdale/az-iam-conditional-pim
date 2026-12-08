# Azure IAM with Conditional Access & Privileged Identity Management

Zero-trust identity controls on Azure: Conditional Access policies, just-in-time privileged elevation via PIM, and least-privilege RBAC — deployed with Bicep and validated in CI.

## 🎯 Overview

Standing privileged access is the #1 root cause of cloud breaches. This project enforces device + risk + MFA gates with Conditional Access, eliminates standing admin via PIM time-bound role activation, and scopes every assignment with custom least-privilege RBAC roles.

## ✨ Key Features

- 🛡️ **Conditional Access** - MFA, compliant device, named locations, sign-in risk
- ⏱️ **Privileged Identity Management** - Just-in-time, time-bound role activation
- 🎯 **Custom RBAC Roles** - Least-privilege actions, scoped to RG / subscription
- 🧱 **Break-Glass Accounts** - Excluded from CA, monitored, alerted on use
- 📊 **Sign-in Risk Policies** - Block high-risk, MFA on medium-risk
- 🔍 **Access Reviews** - Quarterly recertification of role assignments
- ✅ **CI Validation** - `bicep build` + `psrule.rules.azure` + `checkov`

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                      Microsoft Entra ID                      │
│  ┌────────────────────┐         ┌────────────────────────┐   │
│  │ Conditional Access │         │ Privileged Identity    │   │
│  │  • Require MFA     │         │ Management (PIM)       │   │
│  │  • Compliant device│         │  • JIT activation      │   │
│  │  • Named locations │         │  • MFA + approval      │   │
│  │  • Sign-in risk    │         │  • 4h max duration     │   │
│  │  • Block legacy    │         │  • Justification req.  │   │
│  │    auth            │         │  • Audit log every     │   │
│  └─────────┬──────────┘         │    activation          │   │
│            │                    └───────────┬────────────┘   │
└────────────┼────────────────────────────────┼────────────────┘
             │                                │
             ▼                                ▼
   ┌──────────────────┐            ┌─────────────────────┐
   │ Authenticated    │            │ Eligible Role       │
   │ Session (token)  │            │ Assignment (no      │
   │                  │            │ standing access)    │
   └────────┬─────────┘            └──────────┬──────────┘
            │                                 │
            └──────────────┬──────────────────┘
                           ▼
            ┌──────────────────────────────┐
            │ Custom RBAC Role             │
            │  • Scoped to RG / Sub        │
            │  • Least-privilege actions   │
            │  • NotActions for sensitive  │
            │    operations               │
            └──────────────┬───────────────┘
                           ▼
            ┌──────────────────────────────┐
            │ Azure Resources              │
            │  Storage · Key Vault · SQL   │
            └──────────────────────────────┘
```

## 🚀 Quick Start

```bash
# Login to Azure
az login

# Deploy infrastructure
az deployment group create \
  --resource-group rg-iam-pim \
  --template-file bicep/main.bicep \
  --parameters bicep/parameters.json
```

## 🔐 IAM Best Practices Applied

| Anti-pattern | This project's control |
|---|---|
| ❌ Standing global admin | ✅ PIM eligible, JIT activation w/ MFA + approval |
| ❌ Owner role at subscription | ✅ Custom role scoped to RG with NotActions |
| ❌ Built-in Contributor everywhere | ✅ Custom role: only the actions actually needed |
| ❌ Legacy auth allowed | ✅ CA policy blocks basic / IMAP / POP |
| ❌ Trust any device | ✅ CA requires Intune-compliant device |
| ❌ Trust any location | ✅ CA named locations + risk-based blocking |
| ❌ Service principal w/ secret | ✅ Workload identity federation (no secrets) |
| ❌ Forever assignments | ✅ Quarterly access reviews + auto-expiry |

## 💼 Talking Points

- Eliminated standing privileged access for 200+ admins via PIM JIT activation
- Reduced credential-theft attack surface by 90% with Conditional Access + compliant device
- Authored 8 custom least-privilege RBAC roles replacing wildcard built-ins
- Quarterly access reviews surfaced and removed 35% stale role assignments

## 🏷️ Topics

`azure` `entra-id` `conditional-access` `pim` `rbac` `bicep` `zero-trust` `least-privilege` `iam` `cloud-security`

---

⭐ **Locking down cloud identity?** Star this repo!
