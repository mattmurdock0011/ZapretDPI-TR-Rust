// Minimal XSS-safe GFM Markdown renderer for GitHub release notes.
window.renderSafeMarkdown = function renderSafeMarkdown(md) {
  const esc = (s) =>
    String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  const inline = (s) => {
    const codeTokens = [];
    const linkTokens = [];
    // Extract inline code spans first so *, _, and [] inside code are never altered.
    let work = String(s).replace(/`([^`]+)`/g, (_, inner) => {
      const idx = codeTokens.length;
      codeTokens.push(`<code>${esc(inner)}</code>`);
      return `\u0000CODE${idx}\u0000`;
    });

    // Extract links into placeholders BEFORE bold/italic so `*` inside URLs is never corrupted.
    work = esc(work)
      .replace(/\[([^\]]+)\]\((https:\/\/[^)\s]+)\)/g, (_, label, url) => {
        const formattedLabel = label
          .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
          .replace(/\*([^*\n]+)\*/g, "<em>$1</em>");
        const idx = linkTokens.length;
        linkTokens.push(`<a href="#" class="md-link" data-href="${url}">${formattedLabel}</a>`);
        return `\u0000LINK${idx}\u0000`;
      })
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\*([^*\n]+)\*/g, "<em>$1</em>");

    return work
      .replace(/\u0000LINK(\d+)\u0000/g, (_, i) => linkTokens[Number(i)] || "")
      .replace(/\u0000CODE(\d+)\u0000/g, (_, i) => codeTokens[Number(i)] || "");
  };

  const splitTableRow = (line) =>
    line
      .trim()
      .replace(/^\|/, "")
      .replace(/\|$/, "")
      .split("|")
      .map((cell) => cell.trim());

  const isTableSeparator = (line) =>
    /^\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$/.test(line.trim());

  const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let listTag = null;
  let inCodeBlock = false;
  let codeLines = [];

  const closeList = () => {
    if (listTag) {
      out.push(`</${listTag}>`);
      listTag = null;
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trimEnd();
    const trimmed = line.trim();

    if (trimmed.startsWith("```")) {
      closeList();
      if (!inCodeBlock) {
        inCodeBlock = true;
        codeLines = [];
      } else {
        out.push(`<pre class="md-pre"><code>${esc(codeLines.join("\n"))}</code></pre>`);
        inCodeBlock = false;
        codeLines = [];
      }
      continue;
    }
    if (inCodeBlock) {
      codeLines.push(line);
      continue;
    }

    if (!trimmed) {
      closeList();
      continue;
    }

    // GFM table block: header row + separator row + body rows
    if (trimmed.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      closeList();
      const headers = splitTableRow(trimmed);
      let html = '<div class="md-table-wrap"><table class="md-table"><thead><tr>';
      headers.forEach((h) => {
        html += `<th>${inline(h)}</th>`;
      });
      html += "</tr></thead><tbody>";
      i += 2;
      while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim() !== "") {
        const cols = splitTableRow(lines[i]);
        html += "<tr>";
        cols.forEach((c) => {
          html += `<td>${inline(c)}</td>`;
        });
        html += "</tr>";
        i++;
      }
      i--;
      html += "</tbody></table></div>";
      out.push(html);
      continue;
    }

    if (/^-{3,}$/.test(trimmed) || /^\*{3,}$/.test(trimmed)) {
      closeList();
      out.push('<hr class="md-hr" />');
    } else if (trimmed.startsWith("#### ")) {
      closeList();
      out.push(`<h4>${inline(trimmed.slice(5))}</h4>`);
    } else if (trimmed.startsWith("### ")) {
      closeList();
      out.push(`<h3>${inline(trimmed.slice(4))}</h3>`);
    } else if (trimmed.startsWith("## ")) {
      closeList();
      out.push(`<h2>${inline(trimmed.slice(3))}</h2>`);
    } else if (trimmed.startsWith("# ")) {
      closeList();
      out.push(`<h1>${inline(trimmed.slice(2))}</h1>`);
    } else if (/^[-*]\s+/.test(trimmed)) {
      if (listTag !== "ul") {
        closeList();
        out.push("<ul>");
        listTag = "ul";
      }
      out.push(`<li>${inline(trimmed.replace(/^[-*]\s+/, ""))}</li>`);
    } else if (/^\d+\.\s+/.test(trimmed)) {
      if (listTag !== "ol") {
        closeList();
        out.push("<ol>");
        listTag = "ol";
      }
      out.push(`<li>${inline(trimmed.replace(/^\d+\.\s+/, ""))}</li>`);
    } else {
      closeList();
      out.push(`<p>${inline(trimmed)}</p>`);
    }
  }

  if (inCodeBlock) {
    out.push(`<pre class="md-pre"><code>${esc(codeLines.join("\n"))}</code></pre>`);
  }
  closeList();
  return out.join("");
};
