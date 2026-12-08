// DeskSeam CUA Guard — MV3 Service Worker

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type === "DESKSEAM_AUDIT_RESULT" && sender?.tab?.id) {
    const tabId = sender.tab.id;
    const verdict = msg.report?.verdict || "PASS";
    const text = verdict === "BLOCK" ? "BLK" : verdict === "WARN" ? "WRN" : "OK";
    const color = verdict === "BLOCK" ? "#C94A38" : verdict === "WARN" ? "#D08833" : "#2D9D68";
    chrome.action.setBadgeText({ tabId, text });
    chrome.action.setBadgeBackgroundColor({ tabId, color });
  }
});
