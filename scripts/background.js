
importScripts(
    "../lib/index.umd.min.js",
    "../lib/punycode.bundle.js",
    "detector.js"
);

chrome.runtime.onInstalled.addListener(() => {
    console.log("PhishGuard installed successfully!");
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {

    if (!changeInfo.url || !tab.url) {
        return;
    }

    const currentURL = tab.url;

    // Ignore browser and extension pages
    if (
        currentURL.startsWith("chrome://") ||
        currentURL.startsWith("chrome-extension://") ||
        currentURL.startsWith("edge://") ||
        currentURL.startsWith("about:")
    ) {
        return;
    }

    const bypassKey = `bypass_${tabId}`;
    const safeURLKey = `safe_${tabId}`;

    // Allow a user-approved URL once
    const bypassData = await chrome.storage.session.get(bypassKey);

    if (bypassData[bypassKey] === currentURL) {
        await chrome.storage.session.remove(bypassKey);
        console.log("PhishGuard: User allowed this URL once.");
        return;
    }

    // Analyse the current URL
    const result = analyzeURL(currentURL);

    console.log("PhishGuard automatic analysis:", result);

    // Save analysis
    await chrome.storage.local.set({
        [`tab_${tabId}`]: result
    });

    // Save the last low-risk website
    if (result.score < 20) {
        await chrome.storage.session.set({
            [safeURLKey]: currentURL
        });
    }

    // Update extension badge
    if (result.status === "High Risk") {

        await chrome.action.setBadgeText({
            tabId,
            text: "!"
        });

        await chrome.action.setBadgeBackgroundColor({
            tabId,
            color: "#dc2626"
        });

    } else if (result.status === "Suspicious") {

        await chrome.action.setBadgeText({
            tabId,
            text: "?"
        });

        await chrome.action.setBadgeBackgroundColor({
            tabId,
            color: "#d97706"
        });

    } else {

        await chrome.action.setBadgeText({
            tabId,
            text: ""
        });
    }

    // Show warning for suspicious and high-risk websites
    if (result.score >= 20) {

        const warningURL =
            chrome.runtime.getURL("warning.html") +
            `?tabId=${tabId}&url=${encodeURIComponent(currentURL)}`;

        console.log("PhishGuard: Opening security warning.");

        await chrome.tabs.update(tabId, {
            url: warningURL
        });
    }
});

// Clean up when a tab is closed
chrome.tabs.onRemoved.addListener(async (tabId) => {

    await chrome.storage.local.remove(`tab_${tabId}`);

    await chrome.storage.session.remove([
        `bypass_${tabId}`,
        `safe_${tabId}`
    ]);
});
