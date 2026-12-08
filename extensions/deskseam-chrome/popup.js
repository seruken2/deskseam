let highlighting = false;

async function inspectCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;

  await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    files: ["content.js"],
  });

  const results = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: (hl) => (window.__deskseamRunAudit ? window.__deskseamRunAudit(hl) : null),
    args: [highlighting],
  });

  const report = results?.[0]?.result;
  if (!report) return;

  const pill = document.getElementById("verdict-pill");
  pill.textContent = report.verdict;
  pill.className = `pill ${report.verdict.toLowerCase()}`;

  document.getElementById("origin-val").textContent = report.origin;
  document.getElementById("ifc-val").textContent = report.ifcEstimate;
  document.getElementById("ugc-val").textContent = String(report.ugcCount);

  const list = document.getElementById("findings-list");
  list.innerHTML = "";
  if (report.findings.length === 0) {
    const li = document.createElement("li");
    li.className = "finding PASS";
    li.textContent = "PASS: No VPI smuggling, IDNA homographs, or spoofed password inputs detected.";
    list.appendChild(li);
  } else {
    for (const f of report.findings) {
      const li = document.createElement("li");
      li.className = `finding ${f.severity}`;
      li.textContent = `[${f.severity} · ${f.id}] ${f.title}`;
      list.appendChild(li);
    }
  }
}

document.getElementById("btn-scan").addEventListener("click", inspectCurrentTab);
document.getElementById("btn-highlight").addEventListener("click", () => {
  highlighting = !highlighting;
  inspectCurrentTab();
});

inspectCurrentTab();
