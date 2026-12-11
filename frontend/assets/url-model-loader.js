import { createUrlFlags } from "./urlflags.js";
import { createModel } from "./model.js";

// Load the bundled model files from this folder. No submitted URL leaves the browser.
async function readJson(file) {
  const response = await fetch(new URL(file, import.meta.url));
  if (!response.ok) throw new Error("A local model file could not be loaded.");
  return response.json();
}

try {
  const [spec, weights] = await Promise.all([
    readJson("url_spec.json"),
    readJson("model.json"),
  ]);
  const urlFlags = createUrlFlags(spec);
  const model = createModel(weights, urlFlags);

  window.dispatchEvent(new CustomEvent("cyber-url-model-ready", {
    detail: {
      predict(url) {
        const result = model.predict(url);
        const label = result.p >= 0.5 ? "Malicious" : result.p >= 0.25 ? "Suspicious" : "Safe";
        const action = {
          Safe: "No strong malicious patterns were found in the URL text. Stay careful; this is not a guarantee.",
          Suspicious: "Do not open it yet. Verify the full domain through the organization’s official app or website.",
          Malicious: "Do not open or share it. Visit the organization through an official route.",
        }[label];
        const reasons = result.analysis.flags
          .sort((a, b) => b.severity - a.severity)
          .slice(0, 5)
          .map((flag) => `${flag.label}: ${flag.why}`);
        const prefixes = {"h:":"host", "p:":"path", "q:":"query", "qk:":"query key", "tld:":"domain ending", "ext:":"file type"};
        if (reasons.length < 5) {
          for (const [token, contribution] of result.tokenContrib) {
            if (contribution <= 0.05 || reasons.length >= 5) break;
            const prefix = Object.keys(prefixes).find((key) => token.startsWith(key));
            const where = prefix ? prefixes[prefix] : "URL";
            const value = prefix ? token.slice(prefix.length) : token;
            reasons.push(`Model noticed the ${where} pattern "${value}".`);
          }
        }

        return {
          score: Math.floor(result.p * 100),
          label,
          reasons,
          action,
          breakdown: result.parts,
        };
      },
    },
  }));
} catch {
  window.dispatchEvent(new CustomEvent("cyber-url-model-error"));
}
