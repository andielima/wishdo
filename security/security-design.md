# WishDo: Security Design Document

[Versão em português](security-design.pt-BR.md)

| | |
|---|---|
| **Author** | Andie Lima |
| **Version** | 0.4 (draft) |
| **Last updated** | 2026-12-18 |
| **Scope** | Accounts, sync and shared lists (version 1) |

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Data inventory and classification](#2-data-inventory-and-classification)
3. [Access control model](#3-access-control-model)
4. [Invites and sharing links](#4-invites-and-sharing-links)
5. [STRIDE threat model](#5-stride-threat-model)
6. [Access control test cases](#6-access-control-test-cases)
7. [References](#7-references)

---

## 1. Purpose and scope

Today WishDo stores lists only on the device (localStorage). Version 1 adds login, cross-device sync and shared lists, which moves data to a server and introduces new risks.

This document defines security decisions **before implementation** (security by design), so access rules are designed, documented and testable from the start.

**Out of scope for this version:** ads (AdMob), in-app purchases and Premium features.

---

## 2. Data inventory and classification

### 2.1 Classification levels

| Level | Definition |
|---|---|
| **High** | Identifies the person or grants access. A leak causes direct harm. |
| **Medium** | Personal content that may reveal habits, plans or relationships. |

Every collected field was assessed against a **necessity** criterion (data minimization, LGPD, Brazil's data protection law, art. 6, III).

### 2.2 Inventory

| Entity | Attributes | Level | Rationale |
|---|---|---|---|
| User (`user`) | email, name, login provider, creation date, profile photo (optional) | High | Personally identifiable information |
| List (`list`) | title, section, icon, theme, pinned, visibility (public/private), owner | Medium | Titles may reveal health, plans or routine |
| Item (`item`) | text, note, done, completion date, position | Medium | Same as lists |
| Member (`member`) | user, list, role | Medium | Reveals relationships between people |
| Invite (`invite`) | token hash, list, role, expiration, usage | High | Grants access; equivalent to a credential |

**Planned for future versions (Premium):** reminders and statistics. They will be classified once specified.

### 2.3 Profile photo controls

- Optional upload; without a photo, an avatar with the name's initial is shown.
- EXIF metadata (GPS location, device model, date) is stripped before storage.
- Only image formats are accepted, with a defined maximum size (upload validation).
- Visible only to members of shared lists.
- Permanently deleted together with the account.

### 2.4 Invite tokens

The database stores only the **hash** of the token, never the token itself. If the database leaks, active invites cannot be used. Details in section 4.

---

## 3. Access control model

The model follows the **principle of least privilege**: each member receives only the permissions their role requires.

### 3.1 Roles

| Role | Description |
|---|---|
| **Owner** (`owner`) | List creator. Full control. |
| **Editor** (`editor`) | Views, checks, adds, edits and deletes items. |
| **Can check** (`checker`) | Views and checks items. Requires an account and owner approval. |
| **Viewer** (`viewer`) | Read-only. On public lists, no account required. |

### 3.2 Permission matrix

| Action | Owner | Editor | Can check | Viewer |
|---|:-:|:-:|:-:|:-:|
| View the list | ✓ | ✓ | ✓ | ✓ |
| Check or uncheck items | ✓ | ✓ | ✓ | ✗ |
| Add, edit or delete items and notes | ✓ | ✓ | ✗ | ✗ |
| Uncheck all / clear done | ✓ | ✓ | ✗ | ✗ |
| Change list name, icon or theme | ✓ | ✗ | ✗ | ✗ |
| Invite members | ✓ | ✗ | ✗ | ✗ |
| Change roles or remove members | ✓ | ✗ | ✗ | ✗ |
| Change visibility (public/private) | ✓ | ✗ | ✗ | ✗ |
| Generate a new link (revokes the previous one) | ✓ | ✗ | ✗ | ✗ |
| Delete the list | ✓ | ✗ | ✗ | ✗ |
| Leave the list | ✗ | ✓ | ✓ | ✓ |

### 3.3 Visibility

- **Private (default):** access only for authenticated members who accepted an invite. Every new list is created private (privacy by default, LGPD art. 46).
- **Public:** anyone with the link has the viewer role. Checking items requires an account and owner approval.
- When making a list public, the app shows an explicit warning: *"anyone with the link will be able to see this list"*.

### 3.4 Design decisions

| ID | Decision | Rationale |
|---|---|---|
| DEC-01 | Permissions depend only on the role; the plan (Free/Premium) only limits quantities. | Mixing billing and authorization increases rule complexity and the risk of flaws. Lets a Free user edit a Premium user's list. |
| DEC-02 | Nobody is added to a list without accepting the invite. | Prevents forced inclusion in offensive or spam lists and ensures consent. |
| DEC-03 | Only the owner invites members. | The owner keeps control over who has access. |
| DEC-04 | Invites are sent by link, with no email lookup. | Prevents user enumeration (finding out who has an account from an email). |
| DEC-05 | All authorization is enforced on the server (Row Level Security). | The app can be modified by an attacker. Mitigates A01: Broken Access Control (OWASP Top 10). |
| DEC-12 | Ownership succession: when the owner leaves a list or deletes their account, ownership passes to the longest-standing editor; with no editors, to the longest-standing "can check" member. If only viewers (or nobody) remain, the list is deleted. The owner can also transfer ownership manually through a discreet option in the list menu. | Prevents shared lists from being deleted along with one person's account. Viewers never inherit ownership, since that would give full control to someone who could not change anything (privilege escalation). |

---

## 4. Invites and sharing links

### 4.1 Invite flow (private list)

1. The owner creates an invite and chooses the role: editor, can check or viewer.
2. The server generates a random token with a cryptographically secure generator (at least 32 bytes) and stores only its SHA-256 hash, the role, the list and the expiration.
3. The owner sends the link (`/invite#<token>`). The token comes after the `#` (fragment), which the browser never sends to the server or other sites, so it does not appear in logs or in the Referer header.
4. The person opens the link. If not signed in, they sign in first.
5. The app sends the token to the server, which checks the hash, expiration, usage and revocation. If valid, it creates the membership with the role **stored in the invite** and marks the invite as used.

### 4.2 Public lists

- A public list has its own view link, separate from invites.
- Anyone opening the link gets the viewer role.
- A signed-in person can request to check items; the request only takes effect after the owner approves it.
- The owner can generate a new link at any time, revoking the previous one.

### 4.3 Design decisions

| ID | Decision | Rationale |
|---|---|---|
| DEC-06 | Invites expire after 3 days. | Links forgotten in old chats stop working. |
| DEC-07 | Private list invites are single-use. | A link forwarded to others grants no further access. |
| DEC-08 | The role is defined by the invite on the server. | The recipient cannot promote themselves by changing the link or request. |
| DEC-09 | The owner can revoke unused invites. | Fixes invites sent to the wrong person. |
| DEC-10 | Removing a member takes effect immediately. | Access is denied on the next request, even with the app open. |
| DEC-11 | Invite acceptance attempts are rate limited. | Makes brute-force attacks on tokens harder. |

---

## 5. STRIDE threat model

| Category | Threat | WishDo example | Mitigation |
|---|---|---|---|
| **S**poofing | Someone impersonates another user | Stolen session; login with a leaked password | Google and Apple sign-in (OAuth); verified email; expiring sessions |
| **T**ampering | Data changed without permission | Viewer checks items; vandalism on a public list | Role-based RLS (DEC-05); checking on public lists requires approval |
| **R**epudiation | Denying an action | "I didn't delete that item" | Record who created or changed each item and when (`created_by`, `updated_by`, `updated_at`) |
| **I**nformation disclosure | Access to someone else's data | IDOR; leaked link; GPS in photo; token in logs | RLS; single-use and expiring invites; EXIF removal; token hashing; token in `#` fragment |
| **D**enial of service | Exhausting resources | Creating thousands of items or invites; huge upload | Rate and size limits; per-plan quantity limits |
| **E**levation of privilege | Gaining more permission than granted | Editor changes own role to owner; XSS in a shared item | Only the owner changes roles (RLS); item text always rendered as text, never HTML; Content Security Policy |

### 5.1 Warning: stored XSS

Today an item's text is only shown to the person who wrote it. With shared lists, an item written by one person is displayed on another person's device. If the text contains code (e.g. `<img src=x onerror=...>`) and the app inserts it as HTML, the code runs on the other person's device and can steal their session (**stored XSS**).

**Controls:** insert content with `textContent` (never `innerHTML`) and configure a Content Security Policy that blocks inline scripts.

---

## 6. Access control test cases

Every ✗ in the permission matrix and every invite decision becomes a test case. Tests must also be run as direct API requests, bypassing the app's interface. 

| ID | Role | Attempt | Expected result |
|---|---|---|---|
| AC-01 | Viewer | Check an item | Denied |
| AC-02 | Can check | Add an item | Denied |
| AC-03 | Editor | Invite a member | Denied |
| AC-04 | Editor | Delete the list | Denied |
| AC-05 | Any user | Access a list by changing the ID in the request (IDOR) | Denied |
| AC-06 | Removed member | Access the list after removal | Denied |
| AC-07 | No account | Access a private list via link | Denied |
| INV-01 | Any user | Use an expired invite | Denied |
| INV-02 | Any user | Use an already used invite | Denied |
| INV-03 | Any user | Use a revoked invite | Denied |
| INV-04 | Invitee | Change the role in the accept request | Invite role kept |
| INV-05 | Any user | Try many tokens in a row | Blocked by rate limit |
| OWN-01 | Owner | Leave a list that has an editor | Longest-standing editor becomes owner |
| OWN-02 | Owner | Leave a list that only has viewers | List deleted; no viewer becomes owner |
| OWN-03 | Any member | Change own role to `owner` | Denied |
| XSS-01 | Editor | Save `<img src=x onerror=alert(1)>` as an item | Shown as text, not executed |

---

## 7. References

- OWASP Top 10 (2021): A01 Broken Access Control, A03 Injection (XSS)
- Microsoft: STRIDE threat model
- OWASP MASVS (Mobile Application Security Verification Standard)
- Lei Geral de Proteção de Dados (Law No. 13,709/2018), arts. 6 and 46
- Supabase: Row Level Security
