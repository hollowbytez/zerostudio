import { describe, expect, it } from "vite-plus/test";
import {
  restorePastedMarkdownLinks,
  serializeRenderedMarkdownFragment,
} from "./markdown-clipboard";

describe("restoring pasted Markdown links", () => {
  it.each([
    {
      case: "repeated labels with distinct destinations",
      plain: "Guide: Guide, Guide.",
      html: '<p>Guide: <a href="https://example.com/start">Guide</a>, <a href="https://example.com/end">Guide</a>.</p>',
      expected: "Guide: [Guide](https://example.com/start), [Guide](https://example.com/end).",
    },
    {
      case: "nested labels, punctuation and native clipboard line breaks",
      plain: "First line\n\nRead [the guide] & notes",
      html: '<p>First line</p><p>Read <a href="https://example.com/guide(part)?a=1&amp;b=2"><strong>[the guide]</strong></a> &amp; notes</p>',
      expected:
        "First line\n\nRead [\\[the guide\\]](https://example.com/guide\\(part\\)?a=1&amp;b=2) & notes",
    },
    {
      case: "linked identifiers inside code samples as code",
      plain: "pub fn new(v: Vec<u8>) -> Self",
      html: '<pre><code>pub fn new(v: <a href="https://doc.rust-lang.org/std/vec/struct.Vec.html">Vec</a>&lt;<a href="https://doc.rust-lang.org/std/primitive.u8.html">u8</a>&gt;) -&gt; Self</code></pre>',
      expected: "pub fn new(v: Vec<u8>) -> Self",
    },
    {
      case: "query-like text outside a pasted link",
      plain: "See https://example.com/api/?view=full",
      html: '<p>See <a href="https://example.com/api/">https://example.com/api/</a>?view=full</p>',
      expected: "See [https://example.com/api/](https://example.com/api/)?view=full",
    },
    {
      case: "bare web addresses that URL normalization rewrites",
      plain:
        "See https://zerostudio.local, https://de.wikipedia.org/wiki/Straße, https://T3.CODES/docs, https://zerostudio.local:443/docs, http://zerostudio.local:80/docs, https://zerostudio.local?q=1, and https://zerostudio.local#top.",
      html: '<p>See <a href="https://zerostudio.local/">https://zerostudio.local</a>, <a href="https://de.wikipedia.org/wiki/Stra%C3%9Fe">https://de.wikipedia.org/wiki/Straße</a>, <a href="https://zerostudio.local/docs">https://T3.CODES/docs</a>, <a href="https://zerostudio.local/docs">https://zerostudio.local:443/docs</a>, <a href="http://zerostudio.local/docs">http://zerostudio.local:80/docs</a>, <a href="https://zerostudio.local/?q=1">https://zerostudio.local?q=1</a>, and <a href="https://zerostudio.local/#top">https://zerostudio.local#top</a>.</p>',
      expected:
        "See https://zerostudio.local, https://de.wikipedia.org/wiki/Straße, https://T3.CODES/docs, https://zerostudio.local:443/docs, http://zerostudio.local:80/docs, https://zerostudio.local?q=1, and https://zerostudio.local#top.",
    },
  ])("keeps $case", ({ plain, html, expected }) => {
    expect(restorePastedMarkdownLinks(plain, html)).toBe(expected);
  });
});

describe("copying rendered links", () => {
  it("keeps query-like text after chat's link wrapper outside the URL", () => {
    const container = document.createElement("div");
    container.innerHTML =
      '<p>See <span><a href="https://example.com/api/">https://example.com/api/</a></span>?view=full</p>';
    expect(serializeRenderedMarkdownFragment(container)).toBe(
      "See [https://example.com/api/](https://example.com/api/)?view=full",
    );
  });
});
