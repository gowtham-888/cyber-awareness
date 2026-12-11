// URL red-flag checks: a line-by-line port of src/urlflags.py (tests/parity.mjs checks they agree).
// createUrlFlags(spec) -> { refang, parse, analyze, modelDocs, splitHost, FLAG_IDS }

export function createUrlFlags(SPEC) {
  const FLAG_IDS = SPEC.flags.map((f) => f.id);
  const META = Object.fromEntries(SPEC.flags.map((f) => [f.id, f]));
  const SECOND = new Set(SPEC.second_level);
  const HOSTING = [...SPEC.hosting_suffixes].sort((a, b) => b.split(".").length - a.split(".").length);
  const FREE = SPEC.free_hosting, DDNS = SPEC.dynamic_dns, SHORT = new Set(SPEC.shorteners);
  const RISKY = new Set(SPEC.risky_tlds);
  const EXEC = new Set(SPEC.exec_ext), ARCH = new Set(SPEC.archive_ext);
  const DBL = new RegExp(`\\.(${SPEC.doc_ext.join("|")})\\.(${SPEC.dbl_exec_ext.join("|")})$`);
  const SENS = new Set(SPEC.sensitive_words);
  const CMS = SPEC.cms_paths;
  const LEET = SPEC.leet;
  const BRANDS = SPEC.brands;
  const WORD_BRANDS = new Set(SPEC.word_brands || []);
  const CONFUSABLE = SPEC.confusables;
  const OFFICIAL = [...new Set(Object.values(BRANDS).flat())].sort();
  const EMBED = new RegExp(`(?:^|/)((?:www\\.)?[a-z0-9\\-]{2,}\\.(?:${SPEC.common_tlds.join("|")})(?:\\.[a-z]{2})?)(?=/|$)`, "g");
  const EMAIL = /[a-z0-9._+\-]+(?:@|%40)[a-z0-9.\-]+\.[a-z]{2,}/g;
  const TOKEN = /[a-z0-9]+/g;
  const PCT = /%[0-9a-f]{2}/gi;
  const SCHEME = /^([a-zA-Z][a-zA-Z0-9+.\-]*):/;
  const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  const PORT = /:(\d*)$/;
  const REDIR = /^(?:https?:)?\/\/([^\/?#&:@]+)|^www\.([^\/?#&:@]+)/;

  const tokens = (s) => s.match(TOKEN) || [];
  const cpLen = (s) => Array.from(s).length;

  function refang(s) {
    s = s.replace(/\s+/g, "");
    s = s.replace(/hxxp/gi, "http");
    s = s.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".");
    s = s.split("[://]").join("://").split("[:]").join(":");
    s = s.replace(/\[@\]|\[at\]/gi, "@");
    return s;
  }

  function parse(u) {
    const r = { scheme: "", special: false, auth_start: 0, userinfo: "", host: "", host_start: 0, port: "", path: "",
      path_start: 0, query: "", query_start: 0, fragment: "", frag_start: 0 };
    const m = u.match(SCHEME);
    let i = 0;
    const mEnd = m ? m[0].length : 0;
    if (m && ["data", "javascript", "vbscript"].includes(m[1].toLowerCase())) {
      r.scheme = m[1].toLowerCase(); r.special = true;
      r.path = u.slice(mEnd); r.path_start = mEnd;
      return r;
    }
    if (m && u.slice(mEnd, mEnd + 2) === "//") { r.scheme = m[1].toLowerCase(); i = mEnd + 2; }
    else if (u.slice(0, 2) === "//") i = 2;
    r.auth_start = i;
    let j = i;
    while (j < u.length && !"/?#\\".includes(u[j])) j++;
    const auth = u.slice(i, j);
    const at = auth.lastIndexOf("@");
    let hs = i;
    if (at >= 0) { r.userinfo = auth.slice(0, at); hs = i + at + 1; }
    const hp = u.slice(hs, j);
    const pm = hp.match(PORT);
    let host = hp;
    if (pm) { r.port = pm[1]; host = hp.slice(0, pm.index); }
    r.host = host.toLowerCase(); r.host_start = hs;
    let k = j;
    while (k < u.length && !"?#".includes(u[k])) k++;
    r.path = u.slice(j, k); r.path_start = j;
    if (k < u.length && u[k] === "?") {
      const q = k + 1;
      while (k < u.length && u[k] !== "#") k++;
      r.query = u.slice(q, k); r.query_start = q;
    }
    if (k < u.length && u[k] === "#") { r.fragment = u.slice(k + 1); r.frag_start = k + 1; }
    return r;
  }

  const labelsOf = (host) => host.split(".").filter(Boolean);

  function ipKind(host) {
    if (IPV4.test(host)) {
      const o = host.split(".").map(Number);
      if (o.some((x) => x > 255)) return "obfuscated";
      if ([10, 127, 0].includes(o[0]) || (o[0] === 192 && o[1] === 168) || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
        (o[0] === 169 && o[1] === 254)) return "private";
      return "public";
    }
    if (/^\d{8,10}$/.test(host) || /^0x[0-9a-f]{6,8}$/.test(host)) return "obfuscated";
    const parts = host.split(".");
    if (parts.length === 4 && parts.every((p) => /^(0x[0-9a-f]+|\d+)$/.test(p)) &&
      parts.some((p) => p.startsWith("0x") || (p.length > 1 && p[0] === "0"))) return "obfuscated";
    return "";
  }

  function splitHost(host) {
    const labels = labelsOf(host);
    if (!labels.length) return ["", "", []];
    let suffix;
    if (labels.length >= 3 && SECOND.has(labels.slice(-2).join("."))) suffix = labels.slice(-2).join(".");
    else suffix = labels[labels.length - 1];
    let n = suffix.split(".").length;
    for (const h of HOSTING) {
      if (host === h) return [host, suffix, []];
      if (host.endsWith("." + h)) { n = h.split(".").length; break; }
    }
    const reg = labels.length > n ? labels.slice(-(n + 1)).join(".") : labels.join(".");
    const sub = labels.length > n + 1 ? labels.slice(0, -(n + 1)) : [];
    return [reg, suffix, sub];
  }

  const registrable = (host) => splitHost(host.toLowerCase())[0];
  const isOfficial = (host) => OFFICIAL.some((d) => host === d || host.endsWith("." + d));

  function deleet(s) {
    s = Array.from(s).map((c) => LEET[c] ?? c).join("");
    return s.split("rn").join("m").split("vv").join("w").split("-").join("");
  }

  function lev1(a, b) {
    if (a === b || Math.abs(a.length - b.length) > 1) return false;
    if (a.length === b.length) {
      const d = [];
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d.push(i);
      return d.length === 1 || (d.length === 2 && d[1] === d[0] + 1 && a[d[0]] === b[d[1]] && a[d[1]] === b[d[0]]);
    }
    if (a.length > b.length) [a, b] = [b, a];
    let i = 0;
    while (i < a.length && a[i] === b[i]) i++;
    return a.slice(i) === b.slice(i + 1);
  }

  function punyDecode(inp) {
    const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
    const d = inp.lastIndexOf("-");
    const out = d > 0 ? Array.from(inp.slice(0, d)) : [];
    if (out.some((c) => c.codePointAt(0) > 127)) return null;
    let i = 0, n = 128, bias = 72, pos = d > 0 ? d + 1 : 0;
    while (pos < inp.length) {
      const oldi = i;
      let w = 1, k = base;
      for (;;) {
        if (pos >= inp.length) return null;
        const cp = inp.charCodeAt(pos++);
        const digit = cp >= 48 && cp <= 57 ? cp - 48 + 26 : cp >= 97 && cp <= 122 ? cp - 97 : cp >= 65 && cp <= 90 ? cp - 65 : -1;
        if (digit < 0) return null;
        i += digit * w;
        const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
        if (digit < t) break;
        w *= base - t;
        k += base;
        if (i > 0x10ffff * 40) return null;
      }
      let delta = Math.floor((i - oldi) / (oldi === 0 ? damp : 2));
      delta += Math.floor(delta / (out.length + 1));
      let kk = 0;
      while (delta > Math.floor(((base - tmin) * tmax) / 2)) { delta = Math.floor(delta / (base - tmin)); kk += base; }
      bias = kk + Math.floor(((base - tmin + 1) * delta) / (delta + skew));
      n += Math.floor(i / (out.length + 1));
      i %= out.length + 1;
      if (n > 0x10ffff) return null;
      out.splice(i, 0, String.fromCodePoint(n));
      i++;
    }
    return out.join("");
  }

  function skeleton(host) {
    const labs = host.split(".").map((lab) => {
      if (lab.startsWith("xn--")) { const dec = punyDecode(lab.slice(4)); return dec !== null ? dec : lab; }
      return lab;
    });
    return Array.from(labs.join(".")).map((c) => CONFUSABLE[c] ?? c).join("");
  }

  function brandIn(text, toks, b) {
    if (b.length >= 5 && !WORD_BRANDS.has(b)) return text.includes(b);
    return toks.includes(b);
  }

  const hasNonAscii = (s) => Array.from(s).some((c) => c.codePointAt(0) > 127);

  function analyze(raw) {
    const url = refang(raw);
    const p = parse(url);
    const flags = {};
    const add = (fid, s, e) => { (flags[fid] ||= []).push([s, e]); };
    const n = url.length;
    if (p.special) add("data_or_js_scheme", 0, p.scheme.length + 1);
    const host = p.host, hs = p.host_start, he = hs + host.length;
    const [reg, suffix, sub] = splitHost(host);
    const ipk = ipKind(host);
    const labels = labelsOf(host);
    const parts = { scheme: p.scheme, userinfo: p.userinfo, host, port: p.port, path: p.path, query: p.query,
      fragment: p.fragment, registrable: reg, suffix, subdomain: sub.join("."), ip: ipk };

    if (host && !p.special) {
      if (ipk === "public" || ipk === "obfuscated") add("ip_host", hs, he);
      if (p.userinfo) add("at_symbol", p.auth_start, hs - 1);
      if (hasNonAscii(host)) add("non_ascii_host", hs, he);
      let pos = 0;
      for (const lab of host.split(".")) {
        if (lab.startsWith("xn--")) add("punycode", hs + pos, hs + pos + lab.length);
        pos += lab.length + 1;
      }
      const regS = host.endsWith(reg) ? he - reg.length : hs;
      const subS = hs, subE = Math.max(hs, regS - 1);
      const regname = reg ? labelsOf(reg)[0] : "";
      const official = isOfficial(host);
      if (!ipk && !official && regname) {
        const rnTokens = regname.split("-");
        const rnFlat = rnTokens.join("");
        const subStr = sub.join(".");
        const subTokens = sub.flatMap((x) => x.split("-"));
        const dl = deleet(regname);
        const pl = p.path.toLowerCase();
        const ptoks = tokens(pl);
        let skName = "";
        if (hasNonAscii(host) || host.includes("xn--")) {
          const skReg = splitHost(skeleton(host))[0];
          skName = skReg ? labelsOf(skReg)[0].split("-").join("") : "";
        }
        for (const b of Object.keys(BRANDS)) {
          if (brandIn(rnFlat, rnTokens, b)) add("brand_domain_misuse", regS, regS + regname.length);
          else if ((b.length >= 5 && !WORD_BRANDS.has(b) && dl.includes(b)) || (b.length >= 6 && lev1(rnFlat, b)) ||
            rnTokens.some((t) => t !== b && deleet(t) === b)) add("brand_lookalike", regS, regS + regname.length);
          if (sub.length && brandIn(subStr, subTokens, b)) add("brand_in_subdomain", subS, subE);
          if (skName && skName !== rnFlat && brandIn(skName, skName.split("-"), b)) add("brand_lookalike", regS, regS + regname.length);
          if (ptoks.includes(b)) {
            const i = pl.indexOf(b);
            add("brand_in_path", p.path_start + i, p.path_start + i + b.length);
          }
        }
        const hl = host.slice(0, host.length - suffix.length);
        for (const m of hl.matchAll(TOKEN)) if (SENS.has(m[0])) add("sensitive_words_host", hs + m.index, hs + m.index + m[0].length);
      }
      if (p.path) {
        for (const m of p.path.toLowerCase().matchAll(TOKEN)) {
          if (SENS.has(m[0])) add("sensitive_words_path", p.path_start + m.index, p.path_start + m.index + m[0].length);
        }
      }
      if (!ipk && labels.length && RISKY.has(labels[labels.length - 1])) add("risky_tld", he - labels[labels.length - 1].length, he);
      for (const d of FREE) if (host === d || host.endsWith("." + d)) { add("free_hosting", he - d.length, he); break; }
      for (const d of DDNS) if (host === d || host.endsWith("." + d)) { add("dynamic_dns", he - d.length, he); break; }
      if (SHORT.has(host.startsWith("www.") ? host.slice(4) : host)) add("shortener", hs, he);
      if (sub.length >= 3) add("many_subdomains", subS, subE);
      if (!ipk) {
        let pos2 = 0;
        const keep = Math.max(0, labels.length - suffix.split(".").length);
        for (const lab of host.split(".").slice(0, keep)) {
          let off = 0;
          for (const piece of lab.split("-")) {
            if (!lab.startsWith("xn--") && piece.length >= 8 && /^[a-z0-9]+$/.test(piece)) {
              let vow = 0, dig = 0;
              for (const c of piece) { if ("aeiou".includes(c)) vow++; if (c >= "0" && c <= "9") dig++; }
              const lett = piece.length - dig;
              if (vow / piece.length < 0.2 || (dig >= 3 && lett >= 3) || /^[0-9a-f]{12,}$/.test(piece)) {
                add("random_host", hs + pos2 + off, hs + pos2 + off + piece.length);
              }
            }
            off += piece.length + 1;
          }
          pos2 += lab.length + 1;
        }
        if (host.split("-").length - 1 - 2 * (host.split("xn--").length - 1) >= 3) add("hyphen_heavy", hs, he);
        if (host.length > 35) add("long_host", hs, he);
      }
      if (p.port && p.port !== "80" && p.port !== "443") add("nonstandard_port", he, he + 1 + p.port.length);
    }

    const pathL = p.path.toLowerCase();
    if (p.path && !p.special) {
      const ls = pathL.lastIndexOf("/");
      const seg = pathL.slice(ls + 1);
      const segS = p.path_start + ls + 1;
      if (seg.includes(".")) {
        const ext = seg.slice(seg.lastIndexOf(".") + 1);
        if (DBL.test(seg)) add("double_extension", segS, segS + seg.length);
        if (EXEC.has(ext)) add("exe_download", segS, segS + seg.length);
        else if (ARCH.has(ext)) add("archive_download", segS, segS + seg.length);
      }
      for (const m of pathL.matchAll(EMBED)) {
        const s1 = m.index + m[0].length - m[1].length;
        add("embedded_domain_path", p.path_start + s1, p.path_start + s1 + m[1].length);
      }
      const i = pathL.indexOf("//");
      if (i >= 0) add("double_slash_path", p.path_start + i, p.path_start + i + 2);
      for (const c of CMS) {
        const j = pathL.indexOf(c);
        if (j >= 0) { add("cms_path", p.path_start + j, p.path_start + j + c.length); break; }
      }
    }
    if (p.query) {
      let pos = 0;
      for (const kv of p.query.split("&")) {
        const eq = kv.indexOf("=");
        if (eq > 0) {
          const v = kv.slice(eq + 1).toLowerCase().split("%25").join("%").split("%3a").join(":").split("%2f").join("/");
          const m = v.match(REDIR);
          if (m) {
            const t = m[1] || m[2];
            if (registrable(t) !== reg) {
              const s = p.query_start + pos + eq + 1;
              add("redirect_param", s, s + kv.length - eq - 1);
            }
          }
        }
        pos += kv.length + 1;
      }
    }
    for (const [part, start] of [[p.query, p.query_start], [p.fragment, p.frag_start]]) {
      for (const m of part.toLowerCase().matchAll(EMAIL)) add("email_in_url", start + m.index, start + m.index + m[0].length);
    }
    const enc = ((p.path + p.query).match(PCT) || []).length;
    if (enc >= 6 || (host && /%[0-9a-f]{2}/i.test(host))) add("encoded_chars", p.path_start, n);
    if (cpLen(url) > 120) add("long_url", 0, n);
    if (p.scheme === "http") add("no_https", 0, 4);

    const out = [];
    for (const fid of FLAG_IDS) {
      if (flags[fid]) {
        const meta = META[fid];
        out.push({ id: fid, label: meta.label, severity: meta.severity, why: meta.why, spans: flags[fid] });
      }
    }
    return { url, parts, flags: out };
  }

  const tok = (prefix, t) => (/^\d+$/.test(t) ? prefix + "<num>" : t.length >= 20 ? prefix + "<long>" : prefix + t);
  const unpct = (s) => s.split("%25").join("%").replace(PCT, " ");

  function modelDocs(raw) {
    const url = refang(raw);
    const p = parse(url);
    let charDoc = p.special ? url : url.slice(p.auth_start);
    charDoc = Array.from(charDoc).slice(0, 300).join("");
    const toks = ["s:" + (p.scheme || "none")];
    if (p.special) {
      for (const t of tokens(p.path.toLowerCase()).slice(0, 30)) toks.push(tok("p:", t));
      return [charDoc, toks.join(" ")];
    }
    const host = p.host;
    const [, suffix] = splitHost(host);
    if (ipKind(host)) toks.push("h:<ip>");
    else {
      toks.push("tld:" + suffix);
      for (const t of tokens(host.slice(0, Math.max(0, host.length - suffix.length)))) toks.push(tok("h:", t));
    }
    if (p.userinfo) {
      toks.push("user:<present>");
      for (const t of tokens(p.userinfo.toLowerCase()).slice(0, 10)) toks.push(tok("u:", t));
    }
    if (p.port) toks.push("port:" + p.port);
    const pathL = p.path.toLowerCase();
    for (const t of tokens(unpct(pathL))) toks.push(tok("p:", t));
    const seg = pathL.slice(pathL.lastIndexOf("/") + 1);
    if (seg.includes(".")) toks.push("ext:" + tok("", tokens(seg.slice(seg.lastIndexOf(".") + 1)).join("")).slice(0, 10));
    for (const kv of p.query ? p.query.split("&") : []) {
      const eq = kv.indexOf("=");
      const key = eq >= 0 ? kv.slice(0, eq) : kv;
      const val = eq >= 0 ? kv.slice(eq + 1) : "";
      const kt = tokens(key.toLowerCase()).join("");
      if (kt) toks.push(tok("qk:", kt));
      for (const t of tokens(unpct(val.toLowerCase()))) toks.push(tok("q:", t));
    }
    if (p.fragment) toks.push("frag:<present>");
    return [charDoc, toks.slice(0, 200).join(" ")];
  }

  function defang(url) {
    // display-only: neutralize the scheme and the host's dots so the URL can't be clicked or auto-linked
    const p = parse(url);
    if (p.special) return url.replace(":", "[:]");
    const a0 = p.auth_start, a1 = p.path_start;
    return (url.slice(0, a0) + url.slice(a0, a1).split(".").join("[.]") + url.slice(a1)).replace(/^http/i, "hxxp");
  }

  return { FLAG_IDS, META, refang, parse, analyze, modelDocs, splitHost, defang, skeleton };
}
