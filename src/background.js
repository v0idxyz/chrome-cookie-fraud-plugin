/**
 * background.js — service worker.
 * Receives findings from content.js, updates badge, stores per-tab results.
 */

"use strict";

// tabId → latest result
const tabResults = new Map();

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg.type !== "COOKIE_SPOOF_RESULT") return;

  const tabId = sender.tab?.id;
  if (!tabId) return;

  tabResults.set(tabId, msg);

  const isFraud = msg.verdict === "FRAUD_DETECTED";

  chrome.action.setBadgeText({
    tabId,
    text: isFraud ? "⚠" : "?",
  });

  chrome.action.setBadgeBackgroundColor({
    tabId,
    color: isFraud ? "#e53e3e" : "#dd6b20",
  });

  // Persist to storage (last 100 detections)
  chrome.storage.local.get({ detections: [] }, ({ detections }) => {
    detections.unshift({
      url: msg.url,
      hostname: msg.hostname,
      verdict: msg.verdict,
      totalSignals: msg.totalSignals,
      findings: msg.findings,
      ts: msg.ts,
    });
    if (detections.length > 100) detections.length = 100;
    chrome.storage.local.set({ detections });
  });
});

// Clear badge when tab navigates away
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading") {
    tabResults.delete(tabId);
    chrome.action.setBadgeText({ tabId, text: "" });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabResults.delete(tabId);
});

// Popup requests current tab result
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type !== "GET_TAB_RESULT") return;
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tabId = tabs[0]?.id;
    sendResponse(tabId ? tabResults.get(tabId) || null : null);
  });
  return true; // async
});
