// The page's own JavaScript, as text, for the checks that read served content.
//
// The crawler follows <a href> links, never <script src>, so on a single-page app (an empty shell and one bundle) the
// code that holds the project URL, the keys and the bucket and table names was never read. This fetches the scripts the
// root document loads from its OWN origin (same scheme, host and port), bounded in number and size. Read-only GETs through safeFetch, so the SSRF gate applies to every request.
import { safeFetch } from "./ssrf.js";
import { SCANNER_USER_AGENT } from "./config.js";

export const MAX_SCRIPTS = 12;
/** A built bundle is 0.5 to 3 MB and its own code comes last, so a short cap would cut off exactly that part. */
export const MAX_SCRIPT_CHARS = 5 * 1024 * 1024;

export interface ScriptCapture { url: string; text: string }

/** Same-origin <script src> URLs of a document, in order, without duplicates. */
export function scriptUrls(html: string, baseUrl: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1]!.trim(), baseUrl);
      if (!/^https?:$/.test(u.protocol) || u.origin !== new URL(baseUrl).origin) continue;
      u.hash = "";
      if (!out.includes(u.href)) out.push(u.href);
    } catch { /* not a URL */ }
    if (out.length >= MAX_SCRIPTS) break;
  }
  // Chunks the page only preloads: code-splitting builds such as TanStack Start list them as <link rel="modulepreload">.
  for (const tag of html.match(/<link\b[^>]*>/gi) ?? []) {
    if (out.length >= MAX_SCRIPTS) break;
    if (!/\brel\s*=\s*["']?modulepreload\b/i.test(tag)) continue;
    const href = /\bhref\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1];
    if (!href) continue;
    try {
      const u = new URL(href, baseUrl);
      if (!/^https?:$/.test(u.protocol) || u.origin !== new URL(baseUrl).origin) continue;
      u.hash = "";
      if (!out.includes(u.href)) out.push(u.href);
    } catch { /* not a URL */ }
  }
  return out;
}

export async function fetchFirstPartyScripts(html: string, baseUrl: string, headers: Record<string, string> = {}): Promise<ScriptCapture[]> {
  const urls = scriptUrls(html, baseUrl);
  const got = await Promise.all(urls.map(async (url): Promise<ScriptCapture | null> => {
    const ctl = new AbortController();
    const id = setTimeout(() => ctl.abort(), 10_000);
    try {
      const res = await safeFetch(url, { headers: { ...headers, "User-Agent": headers["User-Agent"] ?? SCANNER_USER_AGENT }, signal: ctl.signal });
      if (res.status < 200 || res.status >= 300) return null;
      const text = (await res.text().catch(() => "")).slice(0, MAX_SCRIPT_CHARS);
      return text ? { url, text } : null;
    } catch {
      return null;
    } finally {
      clearTimeout(id);
    }
  }));
  return got.filter((g): g is ScriptCapture => g !== null);
}
