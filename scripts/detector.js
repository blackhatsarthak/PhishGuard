
function analyzeURL(url) {
    let score = 0;
    const reasons = [];

    try {
        const parsedURL = new URL(url);
        const hostname = parsedURL.hostname.toLowerCase();

        const domainInfo = tldts.parse(hostname);

        const registeredDomain = domainInfo.domain || null;
        const subdomain = domainInfo.subdomain || "";

        function addFinding(points, reason) {
            if (!reasons.includes(reason)) {
                score += points;
                reasons.push(reason);
            }
        }

        // Check 1: HTTP instead of HTTPS
        if (parsedURL.protocol === "http:") {
            addFinding(10, "Website does not use HTTPS");
        }

        // Check 2: IP address detection
        const isIPAddress = domainInfo.isIp;

        if (isIPAddress) {
            addFinding(25, "Website uses an IP address");
        }

        // Check 3: URL path analysis
        // Common words like login, verify and account
        // do not add risk points by themselves.

        // Check 4: Excessive subdomains
        const subdomainCount = subdomain
            ? subdomain.split(".").length
            : 0;

        if (!isIPAddress && subdomainCount > 1) {
            addFinding(15, "Excessive subdomains detected");
        }

        // Check 5: URL user information
        if (parsedURL.username || parsedURL.password) {
            addFinding(20, "URL contains suspicious user information");
        }

        // Check 6: URL shorteners
        const shorteners = [
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "is.gd",
            "cutt.ly"
        ];

        if (shorteners.includes(registeredDomain)) {
            addFinding(20, "URL uses a shortening service");
        }

        // Check 7: Punycode detection
        const hostnameParts = hostname.split(".");
        const unicodeHostname = Punycode.toUnicode(hostname);
        const unicodeParts = unicodeHostname.split(".");

        const usesPunycode = hostnameParts.some(part =>
            part.startsWith("xn--")
        );

        if (usesPunycode) {
            addFinding(
                5,
                "Domain contains an internationalized Punycode label"
            );
        }

        // Check 8: Mixed-script detection
        function hasMixedScripts(label) {
            const scripts = [
                /\p{Script=Latin}/u,
                /\p{Script=Cyrillic}/u,
                /\p{Script=Greek}/u
            ];

            const detectedScripts = scripts.filter(
                script => script.test(label)
            ).length;

            return detectedScripts > 1;
        }

        unicodeParts.forEach(label => {
            if (hasMixedScripts(label)) {
                addFinding(
                    30,
                    "Domain contains mixed writing systems"
                );
            }
        });

        // Check 9: Brand database
        const brands = [
            {
                name: "Google",
                label: "google",
                domains: [
                    "google.com",
                    "google.co.in",
                    "google.in"
                ]
            },
            {
                name: "Microsoft",
                label: "microsoft",
                domains: [
                    "microsoft.com",
                    "microsoftonline.com"
                ]
            },
            {
                name: "PayPal",
                label: "paypal",
                domains: [
                    "paypal.com",
                    "paypal.me"
                ]
            },
            {
                name: "Amazon",
                label: "amazon",
                domains: [
                    "amazon.com",
                    "amazon.in",
                    "amazon.co.uk"
                ]
            },
            {
                name: "Instagram",
                label: "instagram",
                domains: ["instagram.com"]
            },
            {
                name: "Facebook",
                label: "facebook",
                domains: ["facebook.com", "fb.com"]
            },
            {
                name: "Apple",
                label: "apple",
                domains: ["apple.com"]
            },
            {
                name: "Netflix",
                label: "netflix",
                domains: ["netflix.com"]
            },
            {
                name: "LinkedIn",
                label: "linkedin",
                domains: ["linkedin.com"]
            },
            {
                name: "Adobe",
                label: "adobe",
                domains: ["adobe.com"]
            },
            {
                name: "Dropbox",
                label: "dropbox",
                domains: ["dropbox.com"]
            },
            {
                name: "Yahoo",
                label: "yahoo",
                domains: ["yahoo.com", "yahoo.co.in"]
            },
            {
                name: "Spotify",
                label: "spotify",
                domains: ["spotify.com"]
            },
            {
                name: "Discord",
                label: "discord",
                domains: ["discord.com", "discord.gg"]
            },
            {
                name: "Twitter",
                label: "twitter",
                domains: ["twitter.com"]
            },
            {
                name: "Steam",
                label: "steam",
                domains: ["steampowered.com", "steamcommunity.com"]
            }
        ];

        // Unicode homoglyph mapping
        function normalizeUnicodeHomoglyph(label) {
            const homoglyphs = {
                "а": "a",
                "в": "b",
                "е": "e",
                "к": "k",
                "м": "m",
                "н": "h",
                "о": "o",
                "р": "p",
                "с": "c",
                "т": "t",
                "у": "y",
                "х": "x",
                "і": "i",
                "ј": "j",
                "ӏ": "l",
                "α": "a",
                "β": "b",
                "ε": "e",
                "ι": "i",
                "κ": "k",
                "μ": "m",
                "ν": "v",
                "ο": "o",
                "ρ": "p",
                "τ": "t",
                "υ": "y",
                "χ": "x"
            };

            return Array.from(label.toLowerCase())
                .map(character =>
                    homoglyphs[character] || character
                )
                .join("");
        }

        // ASCII lookalike normalization
        function normalizeASCIILookalike(label) {
            return label
                .toLowerCase()
                .replace(/rn/g, "m")
                .replace(/0/g, "o")
                .replace(/1/g, "l");
        }

        // Calculate Levenshtein edit distance
        function levenshteinDistance(a, b) {
            const matrix = [];

            for (let i = 0; i <= a.length; i++) {
                matrix[i] = [i];
            }

            for (let j = 0; j <= b.length; j++) {
                matrix[0][j] = j;
            }

            for (let i = 1; i <= a.length; i++) {
                for (let j = 1; j <= b.length; j++) {
                    const cost =
                        a[i - 1] === b[j - 1] ? 0 : 1;

                    matrix[i][j] = Math.min(
                        matrix[i - 1][j] + 1,
                        matrix[i][j - 1] + 1,
                        matrix[i - 1][j - 1] + cost
                    );
                }
            }

            return matrix[a.length][b.length];
        }

        // Terms commonly associated with account impersonation
        const suspiciousSubdomainTerms = [
            "login",
            "signin",
            "sign-in",
            "verify",
            "verification",
            "account",
            "secure",
            "security",
            "auth",
            "authenticate",
            "update",
            "billing",
            "support-login"
        ];

        // Check each brand
        brands.forEach(brand => {

            // Ignore official registered domains
            if (brand.domains.includes(registeredDomain)) {
                return;
            }

            // Correctly identify subdomain labels using tldts
            const unicodeSubdomain =
                Punycode.toUnicode(subdomain);

            const subdomainLabels = unicodeSubdomain
                ? unicodeSubdomain.toLowerCase().split(".")
                : [];

            // Detect exact brand labels or brand + suspicious terms
            const hasBrandInSubdomain = subdomainLabels.some(label => {

                if (label === brand.label) {
                    return true;
                }

                const parts = label.split(/[-_]/);

                if (!parts.includes(brand.label)) {
                    return false;
                }

                return parts.some(part =>
                    suspiciousSubdomainTerms.includes(part)
                );
            });

            if (hasBrandInSubdomain) {
                addFinding(
                    35,
                    `Possible ${brand.name} impersonation in subdomain`
                );
            }

            // Inspect the registered domain label
            const domainLabel = registeredDomain
                ? registeredDomain.split(".")[0]
                : "";

            const label = Punycode.toUnicode(domainLabel);

            const unicodeNormalized =
                normalizeUnicodeHomoglyph(label);

            const asciiNormalized =
                normalizeASCIILookalike(label);

            const containsNonASCII =
                /[^\x00-\x7F]/.test(label);

            // Unicode homograph detection
            if (
                containsNonASCII &&
                unicodeNormalized === brand.label
            ) {
                addFinding(
                    35,
                    `Possible ${brand.name} Unicode homograph detected`
                );
                return;
            }

            // Exact brand name on a non-official domain
            if (label === brand.label) {
                addFinding(
                    25,
                    `Possible ${brand.name} impersonation: brand name used on a non-official domain`
                );
                return;
            }

            // Brand name followed or preceded by a separator
            const delimitedBrandPattern = new RegExp(
                `(?:^|[-_])${brand.label}(?:[-_]|$)`
            );

            if (
                !containsNonASCII &&
                delimitedBrandPattern.test(label)
            ) {
                addFinding(
                    25,
                    `Possible ${brand.name} brand name used in a suspicious domain variation`
                );
                return;
            }

            // ASCII lookalike detection
            if (
                !containsNonASCII &&
                asciiNormalized === brand.label &&
                label !== brand.label
            ) {
                addFinding(
                    30,
                    `Possible ${brand.name} ASCII lookalike detected`
                );
                return;
            }

            // Ordinary spelling variations
            if (
                asciiNormalized.length < 5 ||
                brand.label.length < 5
            ) {
                return;
            }

            const distance = levenshteinDistance(
                asciiNormalized,
                brand.label
            );

            const allowedDistance =
                brand.label.length >= 8 ? 2 : 1;

            if (
                distance > 0 &&
                distance <= allowedDistance
            ) {
                addFinding(
                    30,
                    `Possible ${brand.name} lookalike domain detected`
                );
            }
        });

        // Final score
        score = Math.min(score, 100);

        let status;

        if (score >= 50) {
            status = "High Risk";
        } else if (score >= 20) {
            status = "Suspicious";
        } else {
            status = "Low Risk";
        }

        return {
            url,
            hostname,
            unicodeHostname,
            registeredDomain,
            subdomain,
            score,
            status,
            reasons
        };

    } catch (error) {
        console.error("PhishGuard detection error:", error);

        return {
            url,
            score: 100,
            status: "Invalid URL",
            reasons: ["Unable to parse URL"]
        };
    }
}
