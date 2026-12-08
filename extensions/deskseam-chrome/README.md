# DeskSeam CUA Guard — Chromium Manifest V3 Extension

Loadable Manifest V3 browser extension for inspecting live webpages under DeskSeam `(origin, surfaceId)` rules before attaching an open-weight Computer Use Agent.

## Capabilities
- Detects **untrusted UGC subtrees** (`.comment-body`, `.markdown-body`, comment threads, `<iframe>`) on otherwise allowlisted hosts (`github.com`, documentation portals).
- Audits **URL `#fragment`** payloads and **mixed-script IDNA homograph** hostnames (`DS-014`).
- Scans visible & hidden DOM text for **U+E0000 Tag smuggling**, **unsafe BiDi overrides**, and **English-literal VPI phrases** (`DS-001` / `DS-002`) while exempting valid **UTS #51 RGI flags & balanced script isolates**.
- Detects **spoofed password inputs** mimicking password controls without native `<input type="password">` (`PF-001`).

## Load in Chromium / Google Chrome / Brave / Edge
1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** and select `extensions/deskseam-chrome/`
4. Click the **DeskSeam CUA Guard** toolbar icon on any page and toggle **Toggle Highlights** to outline untrusted UGC subtrees and spoofed fields directly on the DOM.
