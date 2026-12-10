---
name: shownform
description: Add HTML or API forms backed by ShownForm with signed, verifiable submission receipts and registered consent wording inside coding agents.
---

# ShownForm Agent Skill

Use this skill when a user asks to add a contact form, waiver form, booking/terms acceptance form, client sign-off form, or agent intake endpoint backed by ShownForm.

## 1. Connect via MCP or Bearer API

- **Stdio MCP:** `npx -y @shownform/mcp` with `SHOWNFORM_AGENT_KEY=sfa_…` (and `SHOWNFORM_API_URL=https://api.shownform.com` if non-default).
- **Remote Streamable HTTP MCP:** `POST https://api.shownform.com/v1/mcp` with `Authorization: Bearer sfa_…`.
- **Workspace provisioning scope:** Mint a workspace or client-group agent key on Trust -> Signing keys (https://shownform.com/dash/keys) with `forms:write` (plus `consent:write` to register consent wording, and `submit` / `read` if the agent also submits or reads receipts).

## 2. Provision a form in-app

1. Call `create_form` (or `POST https://api.shownform.com/v1/forms`) with `name`, `template` (`consent_acceptance`, `contact_general`, `agent_intake`, or `application_intake`), and optional `consent: { version, bodyText }`.
   - For agency workspaces using a client-scoped key, include `clientId`.
2. `create_form` returns `formId`, submit-only `accessKey` (`sfak_…`), `submitUrl` (`https://api.shownform.com/submit`), `consentVersion`, and a ready-to-paste `htmlSnippet`.
3. For an existing form, call `list_forms` and `get_embed_snippet` (or `GET https://api.shownform.com/v1/forms/:formId/embed`).

## 3. HTML Form Rules (Strict)

- Always post to `https://api.shownform.com/submit` with `method="POST"` and `<input type="hidden" name="access_key" value="sfak_...">`.
- Keep the honeypot field (`<input type="text" name="botcheck" style="display:none" tabindex="-1" autocomplete="off">`).
- For consent/waiver forms:
  - Send `<input type="hidden" name="consent_version" value="...">` matching the registered version.
  - Render an **unticked** required checkbox (`<input type="checkbox" name="consent_accepted" value="yes" required>`). Never pre-check it.
  - Never add a hidden `consent_text` input; the server binds the exact registered text byte-for-byte.
- Never add `<input type="file">` (file uploads are off).
- If Turnstile is enabled on the form, do not drop a raw token script blindly—preserve existing form structure and keep client sitekey public only.

## 4. Verify Receipts & Respect Claims Boundaries

- Inspect or verify receipts with `get_receipt`, `verify_receipt`, or offline via `npx @shownform/verify --receipt receipt.json --keys key-history.json` (hosted UI: https://shownform.com/verify).
- Accurate claims only: state that a receipt is technical evidence of what ShownForm stored, when ShownForm recorded it (using ShownForm's clock unless an external anchor is attached), and what notification hand-off was attempted. Never describe a receipt as legally binding, a legal finding, HIPAA/SOC 2 compliant, or independent legal advice.
