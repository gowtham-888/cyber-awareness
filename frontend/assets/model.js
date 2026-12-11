// Browser inference for the TF-IDF + logistic regression URL model exported by src/export_js.py.
// Reproduces scikit-learn's TfidfVectorizer (char 3-5-grams, whitespace-split tokens, sublinear tf, l2 norm).

function charNgrams(doc, [lo, hi]) {
  const chars = Array.from(doc.toLowerCase().replace(/\s\s+/g, " "));
  const out = [];
  for (let n = lo; n <= Math.min(hi, chars.length); n++) {
    for (let i = 0; i + n <= chars.length; i++) out.push(chars.slice(i, i + n).join(""));
  }
  return out;
}

function tfidf(grams, terms) {
  const counts = new Map();
  for (const g of grams) if (Object.prototype.hasOwnProperty.call(terms, g)) counts.set(g, (counts.get(g) || 0) + 1);
  const vals = new Map();
  let norm = 0;
  for (const [g, c] of counts) {
    const v = (1 + Math.log(c)) * terms[g][0];
    vals.set(g, v);
    norm += v * v;
  }
  norm = Math.sqrt(norm) || 1;
  let score = 0;
  const contrib = [];
  for (const [g, v] of vals) {
    const c = (v / norm) * terms[g][1];
    score += c;
    contrib.push([g, c]);
  }
  return { score, contrib };
}

export function createModel(M, uf) {
  function predict(url) {
    const [charDoc, tokDoc] = uf.modelDocs(url);
    const c = tfidf(charNgrams(charDoc, M.char.ngram_range), M.char.terms);
    const t = tfidf(tokDoc.match(/[^ ]+/g) || [], M.toks.terms);
    const analysis = uf.analyze(url);
    const got = new Set(analysis.flags.map((f) => f.id));
    let flagScore = 0;
    const flagContrib = {};
    M.flags.ids.forEach((id, i) => {
      if (got.has(id)) {
        const v = M.flags.scale * M.flags.coef[i];
        flagScore += v;
        flagContrib[id] = v;
      }
    });
    const logit = M.intercept + c.score + t.score + flagScore;
    const p = 1 / (1 + Math.exp(-logit));
    return {
      p,
      label: p >= M.threshold ? "malicious" : "benign",
      logit,
      parts: { intercept: M.intercept, chars: c.score, tokens: t.score, flags: flagScore },
      tokenContrib: t.contrib.sort((a, b) => b[1] - a[1]),
      charContrib: c.contrib.sort((a, b) => b[1] - a[1]),
      flagContrib,
      analysis,
    };
  }
  return { predict };
}
