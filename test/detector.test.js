
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const tldts = require("tldts");
const Punycode = require("punycode/");

const detectorPath = path.join(
    __dirname,
    "../scripts/detector.js"
);

const detectorCode = fs.readFileSync(
    detectorPath,
    "utf8"
);

const sandbox = {
    tldts,
    Punycode,
    URL,
    console
};

vm.createContext(sandbox);
vm.runInContext(detectorCode, sandbox);

function checkURL(url) {
    return sandbox.analyzeURL(url);
}

// TEST 1
test("Official Google domain should be Low Risk", () => {
    const result = checkURL("https://www.google.com");

    assert.equal(result.score, 0);
    assert.equal(result.status, "Low Risk");
    assert.equal(result.reasons.length, 0);
});

// TEST 2
test("Legitimate IDN should not be flagged as phishing", () => {
    const result = checkURL("https://xn--bcher-kva.de");

    assert.equal(result.score, 5);
    assert.equal(result.status, "Low Risk");
});

// TEST 3
test("PayPal ASCII lookalike should be detected", () => {
    const result = checkURL("https://paypa1.com");

    assert.equal(result.status, "Suspicious");

    assert.ok(result.reasons.includes(
        "Possible PayPal ASCII lookalike detected"
    ));
});

// TEST 4
test("PayPal Unicode homograph should be detected", () => {
    const result = checkURL("https://xn--80aa0cbo65f.com");

    assert.equal(result.status, "Suspicious");

    assert.ok(result.reasons.includes(
        "Possible PayPal Unicode homograph detected"
    ));
});

// TEST 5
test("Google mixed-script homograph should be High Risk", () => {
    const result = checkURL("https://g\u043eogle.com");

    assert.equal(result.status, "High Risk");

    assert.ok(result.reasons.includes(
        "Domain contains mixed writing systems"
    ));
});

// TEST 6
test("Ordinary login page should not receive keyword risk points", () => {
    const result = checkURL("https://example.com/login");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);

    assert.equal(
        result.reasons.some(reason =>
            reason.startsWith("Suspicious keyword:")
        ),
        false
    );
});

// TEST 7
test("Verify-account path alone should not trigger keyword risk", () => {
    const result = checkURL(
        "https://example.com/verify-account"
    );

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);

    assert.equal(
        result.reasons.some(reason =>
            reason.startsWith("Suspicious keyword:")
        ),
        false
    );
});

// TEST 8
test("Legitimate Google subdomain should remain Low Risk", () => {
    const result = checkURL("https://accounts.google.com");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);
});

// TEST 9
test("Fake Google subdomain should be detected", () => {
    const result = checkURL(
        "https://google.com.fake-site.com"
    );

    assert.ok(result.score >= 20);
    assert.ok(result.status !== "Low Risk");
});

// TEST 10
test("Official Apple domain should remain Low Risk", () => {
    const result = checkURL("https://apple.com");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);
});

// TEST 11
test("Fake Apple subdomain should be detected", () => {
    const result = checkURL(
        "https://apple.com.fake-site.com"
    );

    assert.ok(result.status !== "Low Risk");

    assert.ok(result.reasons.includes(
        "Possible Apple impersonation in subdomain"
    ));
});

// TEST 12
test("Fake Netflix subdomain should be detected", () => {
    const result = checkURL(
        "https://netflix.com.fake-site.com"
    );

    assert.ok(result.status !== "Low Risk");

    assert.ok(result.reasons.includes(
        "Possible Netflix impersonation in subdomain"
    ));
});

// TEST 13
test("Official Facebook domain should remain Low Risk", () => {
    const result = checkURL("https://facebook.com");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);
});

// TEST 14
test("Official Discord domain should remain Low Risk", () => {
    const result = checkURL("https://discord.com");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);
});

// TEST 15
test("Official Steam domain should remain Low Risk", () => {
    const result = checkURL("https://steampowered.com");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);
});

// TEST 16
test("Unrelated domain with apple-support subdomain should not trigger brand detection", () => {
    const result = checkURL(
        "https://apple-support.example.com"
    );

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);

    assert.equal(
        result.reasons.some(reason =>
            reason.includes("Apple impersonation")
        ),
        false
    );
});

// TEST 17
test("Google brand inside registered domain should be detected", () => {
    const result = checkURL(
        "https://google-login.com"
    );

    assert.ok(result.score >= 20);
    assert.notEqual(result.status, "Low Risk");
});

// TEST 18
test("Google ASCII lookalike should be detected", () => {
    const result = checkURL(
        "https://g00gle.com"
    );

    assert.notEqual(result.status, "Low Risk");
});

// TEST 19
test("Fake Google domain with a legitimate-looking path should be detected", () => {
    const result = checkURL(
        "https://google.com.fake-site.com/login"
    );

    assert.notEqual(result.status, "Low Risk");
});

// TEST 20
test("Bitly shortener should be detected", () => {
    const result = checkURL("https://bit.ly/");

    assert.equal(result.score, 20);
    assert.equal(result.status, "Suspicious");

    assert.ok(result.reasons.includes(
        "URL uses a shortening service"
    ));
});

// TEST 21
test("TinyURL shortener should be detected", () => {
    const result = checkURL("https://tinyurl.com/");

    assert.equal(result.score, 20);
    assert.equal(result.status, "Suspicious");

    assert.ok(result.reasons.includes(
        "URL uses a shortening service"
    ));
});

// TEST 22
test("Bitly's main domain should not be flagged just for resembling bit.ly", () => {
    const result = checkURL("https://bitly.com/");

    assert.equal(result.status, "Low Risk");
    assert.equal(result.score, 0);
});

// TEST 23
test("Google brand in a hyphenated subdomain should be detected", () => {
    const result = checkURL(
        "https://google-login.example.com"
    );

    assert.ok(result.status !== "Low Risk");

    assert.ok(result.reasons.some(reason =>
        reason.includes("Google impersonation in subdomain")
    ));
});

// TEST 24
test("Brand at registered-domain level should not be mistaken for a subdomain on .co.uk", () => {
    const result = checkURL(
        "https://paypal.co.uk"
    );

    assert.equal(
        result.reasons.some(reason =>
            reason === "Possible PayPal impersonation in subdomain"
        ),
        false
    );
});

// TEST 25
test("Hyphenated brand subdomain should also be detected with a multi-part suffix", () => {
    const result = checkURL(
        "https://google-login.example.co.uk"
    );

    assert.ok(result.status !== "Low Risk");

    assert.ok(result.reasons.some(reason =>
        reason.includes("Google impersonation in subdomain")
    ));
});
