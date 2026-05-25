import { checkDomainForPhishing, type VirusTotalStats } from "../utils/urlChecker";

const OPENPHISH_FEED_URL = "https://openphish.com/feed.txt";
const OPENPHISH_CACHE_KEY = "openphish_feed";
const OPENPHISH_TS_KEY = "openphish_ts";
const OPENPHISH_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const CONTEXT_MENU_ID = "scan-url-for-phishing";
const CONTEXT_SCAN_STORAGE_KEY = "contextMenuScan";

interface PopupVirusTotalState {
  status: "available" | "pending" | "missing_key" | "quota_limited" | "error";
  maliciousCount: number;
  rawStats: VirusTotalStats | null;
  vtScore: number;
  message?: string;
  submitted?: boolean;
  source: "live" | "cache";
}

interface PopupPayload {
  type: "PHISHING_REPORT";
  rawUrl: string;
  url: string;
  score: number;
  vt: PopupVirusTotalState;
  openphish: {
    hit: boolean;
  };
}

interface RefreshPhishingReportMessage {
  type: "REFRESH_PHISHING_REPORT";
  url: string;
}

interface ContextMenuScanState {
  createdAt: number;
  rawUrl: string;
  payload: PopupPayload;
}

const activeScanPromises = new Map<string, Promise<PopupPayload | null>>();

// Fetch and update the OpenPhish feed
async function updateOpenPhishFeed(): Promise<Set<string>> {
  try {
    const resp = await fetch(OPENPHISH_FEED_URL);
    if (!resp.ok) throw new Error(`OpenPhish returned ${resp.status}`);
    const text = await resp.text();
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    // Normalize feed entries to canonical URL (lowercase)
    const normalized = lines.map(extractHostname);
    const set = new Set(normalized);

    await chrome.storage.local.set({
      [OPENPHISH_CACHE_KEY]: Array.from(set),
      [OPENPHISH_TS_KEY]: Date.now(),
    });

    return set;
  } catch (error) {
    console.error("Failed to fetch OpenPhish:", error);
    const cached = await chrome.storage.local.get([OPENPHISH_CACHE_KEY]);
    return new Set((cached[OPENPHISH_CACHE_KEY] as string[]) || []);
  }
}

// Ensure feed is fresh 
async function getOpenPhishSet(): Promise<Set<string>> {
  const state = await chrome.storage.local.get([OPENPHISH_CACHE_KEY, OPENPHISH_TS_KEY]);
  const ts = state[OPENPHISH_TS_KEY] as number | undefined;
  const now = Date.now();

  if (!ts || now - ts > OPENPHISH_TTL_MS) {
    return updateOpenPhishFeed();
  }

  const arr = (state[OPENPHISH_CACHE_KEY] as string[]) || [];
  return new Set(arr.map((s) => extractHostname(s.toLowerCase())));
}

// checks the URL against OpenPhish feed
async function isInOpenPhish(rawUrl: string): Promise<boolean> {
  try {
    const feed = await getOpenPhishSet();
    const hostname = extractHostname(rawUrl);

    if (feed.has(hostname)) {
      return true;
    }

    return false;
  } catch {
    return false;
  }
}

function isScannableUrl(rawUrl: string) {
  try {
    const url = new URL(rawUrl);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

function normalizeDirectScannableUrl(rawUrl: string | undefined) {
  if (!rawUrl) return null;

  const candidate = rawUrl.trim();
  return isScannableUrl(candidate) ? candidate : null;
}

function normalizeSelectedUrl(selectionText: string | undefined) {
  if (!selectionText) return null;

  const match = selectionText
    .trim()
    .match(/https?:\/\/[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"']*)?/i);

  if (!match) return null;

  const selectedUrl = match[0].replace(/[),.;!?]+$/g, "");
  const candidate = /^https?:\/\//i.test(selectedUrl)
    ? selectedUrl
    : `https://${selectedUrl}`;

  return isScannableUrl(candidate) ? candidate : null;
}

function resolveContextMenuScanUrl(info: chrome.contextMenus.OnClickData) {
  return (
    normalizeDirectScannableUrl(info.linkUrl) ??
    normalizeSelectedUrl(info.selectionText) ??
    normalizeDirectScannableUrl(info.pageUrl)
  );
}

// map VirusTotal stats -> 0..100
function calculateVTScore(stats: {
  harmless?: number;
  malicious?: number;
  suspicious?: number;
  undetected?: number;
  timeout?: number;
}): number {
  const harmless = stats.harmless ?? 0;
  const malicious = stats.malicious ?? 0;
  const suspicious = stats.suspicious ?? 0;
  const undetected = stats.undetected ?? 0;
  const timeout = stats.timeout ?? 0;

  const total = harmless + malicious + suspicious + undetected + timeout;
  if (total === 0) return 0;

  const bad = malicious + suspicious;
  return Math.round((bad / total) * 100);
}

// Combine signals from VT score + OpenPhish boolean into final score 0..100
function combineScores(vtScore: number, inOpenPhish: boolean): number {
  if (inOpenPhish) {
    // If OpenPhish lists it push score to 85
    return Math.max(vtScore, 85);
  }
  return vtScore;
}

// De-fang URL for display
function deFangUrl(raw: string): string {
  return raw
    .replace(/^https?:\/\//i, (match) =>
      match.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://"
    )
    .replace(/\./g, "[.]");
}

// Extract hostname from URL
function extractHostname(raw: string): string {
  try {
    const u = new URL(raw.includes("://") ? raw : `http://${raw}`);
    return u.hostname.toLowerCase();
  } catch {
    return raw.toLowerCase();
  }
}

function showPhishingNotification(url: string, score: number) {
  chrome.notifications.create({
    type: "basic",
    iconUrl: chrome.runtime.getURL("icons/icon128.png"),
    title: "Malicious Website potentially detected",
    message: `URL: ${deFangUrl(url)}\nRisk Score: ${score}`,
  });
}

async function performScanUrl(rawUrl: string): Promise<PopupPayload | null> {
  if (!isScannableUrl(rawUrl)) return null;

  try {
    const result = await checkDomainForPhishing(rawUrl);
    const stats = result.stats ?? {};
    const vtScore = calculateVTScore(stats);
    const openPhishHit = await isInOpenPhish(rawUrl);
    const finalScore = combineScores(vtScore, openPhishHit);
    const displayUrl = deFangUrl(rawUrl);

    if (finalScore >= 3) {
      showPhishingNotification(rawUrl, finalScore);
    }

    const payload: PopupPayload = {
      type: "PHISHING_REPORT",
      rawUrl,
      url: displayUrl,
      score: finalScore,
      vt: {
        status: result.status,
        maliciousCount: result.maliciousCount,
        rawStats: result.stats,
        vtScore,
        message: result.message,
        submitted: result.submitted,
        source: result.source,
      },
      openphish: {
        hit: openPhishHit,
      },
    };

    await chrome.storage.local.set({
      lastScore: finalScore,
      lastUrl: displayUrl,
      lastRawUrl: rawUrl,
      lastVT: payload.vt,
      lastOpenPhish: payload.openphish,
    });

    chrome.runtime.sendMessage(payload);
    return payload;
  } catch (error) {
    console.error("Error checking domain:", error);
    return null;
  }
}

function scanUrl(rawUrl: string): Promise<PopupPayload | null> {
  if (!isScannableUrl(rawUrl)) return Promise.resolve(null);

  const activeScan = activeScanPromises.get(rawUrl);
  if (activeScan) return activeScan;

  const scanPromise = performScanUrl(rawUrl).finally(() => {
    activeScanPromises.delete(rawUrl);
  });

  activeScanPromises.set(rawUrl, scanPromise);
  return scanPromise;
}

function registerContextMenu() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: "Scan URL for phishing",
      contexts: ["link", "selection", "page"],
    });
  });
}

async function scanContextMenuUrl(rawUrl: string) {
  const payload = await scanUrl(rawUrl);
  if (!payload) return;

  const contextScan: ContextMenuScanState = {
    createdAt: Date.now(),
    rawUrl,
    payload,
  };

  await chrome.storage.local.set({
    [CONTEXT_SCAN_STORAGE_KEY]: contextScan,
  });

  try {
    await chrome.action.openPopup();
  } catch (error) {
    console.error("Failed to open phishing scan popup:", error);
  }
}

registerContextMenu();

chrome.tabs.onUpdated.addListener(async (_tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    await scanUrl(tab.url);
  }
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== CONTEXT_MENU_ID) {
    return;
  }

  const targetUrl = resolveContextMenuScanUrl(info);
  if (!targetUrl) {
    return;
  }

  void scanContextMenuUrl(targetUrl);
});

chrome.runtime.onMessage.addListener((message: RefreshPhishingReportMessage) => {
  if (message.type !== "REFRESH_PHISHING_REPORT") {
    return;
  }

  void scanUrl(message.url);
});
