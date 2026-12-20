
document.addEventListener("DOMContentLoaded", async () => {

    const urlElement = document.getElementById("current-url");
    const statusElement = document.getElementById("security-status");
    const reasonsElement = document.getElementById("detection-reasons");

    function displayError(message) {
        urlElement.textContent = "URL unavailable";
        statusElement.textContent = message;
        reasonsElement.replaceChildren();

        const item = document.createElement("li");
        item.textContent = "PhishGuard could not analyse this page.";
        reasonsElement.appendChild(item);
    }

    try {
        const tabs = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        const currentTab = tabs[0];

        if (!currentTab || !currentTab.url || !currentTab.id) {
            displayError("URL unavailable");
            return;
        }

        const currentURL = currentTab.url;

        // Ignore browser and extension pages
        const restrictedPrefixes = [
            "chrome://",
            "chrome-extension://",
            "edge://",
            "about:",
            "devtools://"
        ];

        if (restrictedPrefixes.some(prefix =>
            currentURL.startsWith(prefix)
        )) {
            displayError("Browser page cannot be analysed");
            return;
        }

        urlElement.textContent = currentURL;

        // Retrieve the analysis saved by background.js
        const storageKey = `tab_${currentTab.id}`;

        const storedData = await chrome.storage.local.get(storageKey);

        const result = storedData[storageKey];

        // Check that the stored result belongs to the current URL
        if (!result || result.url !== currentURL) {
            displayError("Analysis not available yet");
            return;
        }

        // Display security status
        statusElement.textContent =
            `${result.status} | Risk Score: ${result.score}/100`;

        // Add status styling
        statusElement.className = "";

        if (result.status === "High Risk") {
            statusElement.classList.add("high-risk");
        } else if (result.status === "Suspicious") {
            statusElement.classList.add("suspicious");
        } else if (result.status === "Low Risk") {
            statusElement.classList.add("low-risk");
        }

        // Display detection reasons safely
        reasonsElement.replaceChildren();

        if (result.reasons && result.reasons.length > 0) {

            result.reasons.forEach(reason => {
                const item = document.createElement("li");
                item.textContent = reason;
                reasonsElement.appendChild(item);
            });

        } else {

            const item = document.createElement("li");
            item.textContent = "No suspicious patterns detected.";
            reasonsElement.appendChild(item);
        }

        console.log("PhishGuard Stored Analysis:", result);

    } catch (error) {

        console.error("PhishGuard Popup Error:", error);
        displayError("Analysis failed");
    }
});
