// Lightweight zero-dependency Markdown-to-HTML renderer for Field532's in-app README tab

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderInline(text) {
  // Stash inline code spans first so *, **, [], and \ inside backticks are preserved verbatim
  const codeSpans = [];
  let working = String(text).replace(/`([^`]+)`/g, (_, code) => {
    const idx = codeSpans.length;
    codeSpans.push(`<code>${escHtml(code)}</code>`);
    return `@@MDCODE_${idx}@@`;
  });

  let out = escHtml(working);
  // Bold + italic
  out = out.replace(/\*\*\*([^*]+)\*\*\*/g, '<strong><em>$1</em></strong>');
  // Bold
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  // Italic
  out = out.replace(/\*([^*]+)\*/g, '<em>$1</em>');
  // Links [label](url) - normalize GitHub GFM double-hyphen #-- anchors to single-hyphen #ids
  out = out.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, href) => {
    const safeHref = href.startsWith('#')
      ? ('#' + href.slice(1).replace(/--+/g, '-'))
      : ((href.startsWith('http://') || href.startsWith('https://') || href.startsWith('mailto:') || href.startsWith('./')) ? href : '#');
    const target = safeHref.startsWith('http') ? ' target="_blank" rel="noopener"' : '';
    return `<a href="${safeHref}"${target}>${label}</a>`;
  });

  return out.replace(/@@MDCODE_(\d+)@@/g, (_, idx) => codeSpans[Number(idx)] || '');
}

function splitTableRow(rawLine) {
  let s = rawLine.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);

  const cells = [];
  let cur = '';
  let inCode = false;
  for (let idx = 0; idx < s.length; idx++) {
    const ch = s[idx];
    if (ch === '\\' && idx + 1 < s.length && s[idx + 1] === '|') {
      cur += '|';
      idx++;
      continue;
    }
    if (ch === '`') {
      inCode = !inCode;
      cur += ch;
      continue;
    }
    if (ch === '|' && !inCode) {
      cells.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function getIndent(line) {
  const m = line.match(/^(\s*)/);
  return m ? m[1].length : 0;
}

function parseListBlock(lines, startIdx, baseIndent) {
  const firstMatch = lines[startIdx].match(/^(\s*)([-*+]|\d+\.)\s+(.*)$/);
  const isOrdered = /^\d+\.$/.test(firstMatch[2]);
  const tag = isOrdered ? 'ol' : 'ul';
  const itemPattern = isOrdered
    ? new RegExp(`^\\s{${baseIndent}}\\d+\\.\\s+(.*)$`)
    : new RegExp(`^\\s{${baseIndent}}[-*+]\\s+(.*)$`);

  const items = [];
  let i = startIdx;

  while (i < lines.length) {
    const m = lines[i].match(itemPattern);
    if (!m) break;
    let itemHtml = renderInline(m[1]);
    i++;

    // Consume indented children (nested lists or indented fenced code blocks) belonging to this list item
    while (i < lines.length) {
      let look = i;
      while (look < lines.length && lines[look].trim() === '') look++;
      if (look >= lines.length) break;

      const nextLine = lines[look];
      const nextIndent = getIndent(nextLine);
      if (nextIndent <= baseIndent) break;

      if (nextLine.trim().startsWith('```')) {
        i = look;
        const lang = nextLine.trim().slice(3).trim();
        const codeLines = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith('```')) {
          codeLines.push(lines[i].slice(Math.min(nextIndent, getIndent(lines[i]))));
          i++;
        }
        if (i < lines.length) i++; // skip closing fence
        itemHtml += `<pre class="md-pre"><code class="lang-${escHtml(lang)}">${escHtml(codeLines.join('\n'))}</code></pre>`;
        continue;
      }

      if (/^\s*([-*+]|\d+\.)\s+/.test(nextLine)) {
        const sub = parseListBlock(lines, look, nextIndent);
        itemHtml += sub.html;
        i = sub.nextIdx;
        continue;
      }

      break;
    }

    items.push(`<li>${itemHtml}</li>`);

    // Allow a blank line between sibling list items when the next non-blank line continues this same list
    if (i < lines.length && lines[i].trim() === '') {
      let look = i;
      while (look < lines.length && lines[look].trim() === '') look++;
      if (look < lines.length && itemPattern.test(lines[look])) {
        i = look;
      } else {
        break;
      }
    }
  }

  return {
    html: `<${tag} class="md-list">${items.join('')}</${tag}>`,
    nextIdx: i,
  };
}

export function renderMarkdown(md) {
  if (!md) return '';
  const lines = String(md).replace(/\r\n/g, '\n').split('\n');
  const html = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.trim().startsWith('```')) {
      const lang = line.trim().slice(3).trim();
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      i++; // skip closing fence
      html.push(`<pre class="md-pre"><code class="lang-${escHtml(lang)}">${escHtml(codeLines.join('\n'))}</code></pre>`);
      continue;
    }

    // Horizontal rule
    if (/^\s*([-*_])\1{2,}\s*$/.test(line)) {
      html.push('<hr class="md-hr">');
      i++;
      continue;
    }

    // Headings
    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const lvl = hMatch[1].length;
      const raw = hMatch[2].trim();
      const slug = raw.toLowerCase().replace(/[^a-z0-9\s-]/g, '').trim().replace(/\s+/g, '-');
      html.push(`<h${lvl} id="${slug}" class="md-h${lvl}">${renderInline(raw)}</h${lvl}>`);
      i++;
      continue;
    }

    // Markdown table
    if (line.includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
      const headers = splitTableRow(line);
      i += 2; // skip header + separator
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      let tbl = '<div class="md-table-wrap"><table class="md-table">';
      if (headers.some((h) => h !== '')) {
        tbl += '<thead><tr>';
        for (const h of headers) tbl += `<th>${renderInline(h)}</th>`;
        tbl += '</tr></thead>';
      }
      tbl += '<tbody>';
      for (const r of rows) {
        tbl += '<tr>' + r.map((c) => `<td>${renderInline(c)}</td>`).join('') + '</tr>';
      }
      tbl += '</tbody></table></div>';
      html.push(tbl);
      continue;
    }

    // Unordered or ordered list (with nested list & indented code block support)
    if (/^\s*([-*+]|\d+\.)\s+/.test(line)) {
      const parsed = parseListBlock(lines, i, getIndent(line));
      html.push(parsed.html);
      i = parsed.nextIdx;
      continue;
    }

    // Blank line
    if (line.trim() === '') {
      i++;
      continue;
    }

    // Paragraph
    const para = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !lines[i].trim().startsWith('```') &&
      !/^#{1,4}\s+/.test(lines[i]) &&
      !/^\s*[-*+]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^\s*([-*_])\1{2,}\s*$/.test(lines[i]) &&
      !(lines[i].includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1]))
    ) {
      para.push(lines[i].trim());
      i++;
    }
    html.push(`<p class="md-p">${renderInline(para.join(' '))}</p>`);
  }

  return html.join('\n');
}
