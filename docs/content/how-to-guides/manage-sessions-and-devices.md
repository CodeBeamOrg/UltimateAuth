---
title: Manage sessions and devices
order: 7
group: how-to-guides
---

# Manage sessions and devices

Sign in from two browser profiles using a disposable account. Use the [session client](/docs/client-sdk/session-management) to list the resulting sessions and identify the current one. For app UI, use the server-authorized session or device operation and reload the list after it succeeds. Use the authentication flow's logout operation to end the current login.

Choose the scope using the [Root, Chain and Session model](/docs/sessions-devices/session-lifecycle). A single login, a device lineage, and an account-wide action can have different effects. Device inventory and active credentials are distinct. See [Device Management](/docs/sessions-devices/device-management) for device-related operations.

Send a protected request from each browser after revocation. When the selected mode validates a previously issued JWT locally, also verify an authoritative operation where supported and confirm eventual expiry. Explore the same concepts with demonstration data in [Identity Lab](https://lab.ultimateauth.com).
