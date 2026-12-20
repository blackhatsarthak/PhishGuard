
document.addEventListener("DOMContentLoaded", async () => {

    const params = new URLSearchParams(window.location.search);

    const originalURL = params.get("url");
    const tabId = Number(params.get("tabId"));

    const websiteElement = document.getElementById("website-url");
    const scoreElement = document.getElementById("risk-score");
    const reasonsElement = document.getElementById("detection-reasons");

    const backButton = document.getElementById("go-back");
    const continueButton = document.getElementById("continue");

    // Validate HTTP and HTTPS URLs only
    function isValidWebURL(value) {
        try {
            const parsed = new URL(value);

            return (
                parsed.protocol === "http:" ||
                parsed.protocol === "https:"
            );
        } catch {
            return false;
        }
    }

    // Validate warning-page parameters
    if (
        !originalURL ||
        !Number.isSafeInteger(tabId) ||
        tabId < 0 ||
        !isValidWebURL(originalURL)
    ) {
        websiteElement.textContent = "Website information unavailable";
        scoreElement.textContent = "Analysis unavailable";
        reasonsElement.textContent = "Invalid website information.";

        backButton.disabled = true;
        continueButton.disabled = true;

        return;
    }

    websiteElement.textContent = originalURL;

    let analysisAvailable = false;

    try {

        const storageKey = `tab_${tabId}`;
        const storedData = await chrome.storage.local.get(storageKey);
        const result = storedData[storageKey];

        if (
            !result ||
            result.url !== originalURL ||
            !Number.isFinite(result.score) ||
            !Array.isArray(result.reasons)
        ) {
            scoreElement.textContent = "Analysis unavailable";
            reasonsElement.textContent =
                "Unable to retrieve valid detection details.";

        } else {

            analysisAvailable = true;

            scoreElement.textContent =
                `${result.status} | Risk Score: ${result.score}/100`;

            const heading = document.querySelector("h2");

            if (result.status === "High Risk") {

                heading.textContent = "High Risk Website Detected";
                heading.style.color = "#f87171";
                scoreElement.style.color = "#f87171";

            } else {

                heading.textContent = "Suspicious Website Detected";
                heading.style.color = "#fbbf24";
                scoreElement.style.color = "#fbbf24";
            }

            reasonsElement.replaceChildren();

            if (result.reasons.length > 0) {

                result.reasons.forEach(reason => {

                    const item = document.createElement("li");
                    item.textContent = String(reason);

                    reasonsElement.appendChild(item);
                });

            } else {

                const item = document.createElement("li");
                item.textContent = "No detection reasons available.";

                reasonsElement.appendChild(item);
            }
        }

    } catch (error) {

        console.error("PhishGuard warning error:", error);

        scoreElement.textContent = "Analysis failed";
        reasonsElement.textContent =
            "Unable to retrieve detection information.";
    }

    // Continue is allowed only when valid analysis exists
    continueButton.disabled = !analysisAvailable;

    // Return to the last saved low-risk website
    backButton.addEventListener("click", async () => {

        backButton.disabled = true;

        try {

            const safeURLKey = `safe_${tabId}`;
            const savedData = await chrome.storage.session.get(safeURLKey);

            const safeURL = savedData[safeURLKey];

            if (safeURL && isValidWebURL(safeURL)) {

                await chrome.tabs.update(tabId, {
                    url: safeURL
                });

            } else {

                await chrome.tabs.update(tabId, {
                    url: "chrome://newtab/"
                });
            }

        } catch (error) {

            console.error("PhishGuard navigation error:", error);
            backButton.disabled = false;
        }
    });

    // Continue to the original website once
    continueButton.addEventListener("click", async () => {

        if (!analysisAvailable || !isValidWebURL(originalURL)) {
            return;
        }

        continueButton.disabled = true;

        try {

            const bypassKey = `bypass_${tabId}`;

            await chrome.storage.session.set({
                [bypassKey]: originalURL
            });

            await chrome.tabs.update(tabId, {
                url: originalURL
            });

        } catch (error) {

            console.error("Unable to continue:", error);

            await chrome.storage.session.remove(
                `bypass_${tabId}`
            );

            continueButton.disabled = false;
        }
    });

});
