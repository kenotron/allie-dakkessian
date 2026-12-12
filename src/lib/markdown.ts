/**
 * Lightweight, safe inline & block Markdown renderer for editorial CMS fields.
 * Supports: **bold**, *italic*, _italic_, ***bold italic***, <em>, <strong>,
 * [links](https://...), line breaks, paragraphs, and bullet lists.
 * Escapes all other raw HTML so CMS content is always safe.
 */

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function isSafeUrl(url: string): boolean {
  const trimmed = url.trim();
  return /^(https?:\/\/|mailto:|\/|#)/i.test(trimmed);
}

/**
 * Renders inline Markdown (bold, italic, links, <em>/<strong>) without wrapping <p>.
 */
export function renderInlineMd(input?: string): string {
  if (!input) return '';
  let out = escapeHtml(input.trim());

  // Allow explicit <em> and <strong> tags if typed in raw mode
  out = out.replace(/&lt;em&gt;([\s\S]*?)&lt;\/em&gt;/gi, '<em>$1</em>');
  out = out.replace(/&lt;strong&gt;([\s\S]*?)&lt;\/strong&gt;/gi, '<strong>$1</strong>');

  // Markdown links: [text](url)
  out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label: string, rawUrl: string) => {
    const url = rawUrl.replace(/&amp;/g, '&');
    if (!isSafeUrl(url)) return label;
    const isExternal = /^https?:\/\//i.test(url);
    const attrs = isExternal ? ' target="_blank" rel="noopener"' : '';
    return `<a href="${escapeHtml(url)}"${attrs}>${label}</a>`;
  });

  // Bold + italic: ***text***
  out = out.replace(/\*\*\*([^*\n]+)\*\*\*/g, '<strong><em>$1</em></strong>');

  // Bold: **text** or __text__
  out = out.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');

  // Italic: *text* or _text_ (avoiding mid-word underscores)
  out = out.replace(/(^|[^\\*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  out = out.replace(/(^|[\s(>\[—–-])_([^_\n]+)_(?=[\s.,;:!?<)\]—–-]|$)/g, '$1<em>$2</em>');

  // Unescape escaped markdown characters
  out = out.replace(/\\([*_[\]])/g, '$1');

  // Preserve single line breaks as <br />
  out = out.replace(/\r?\n/g, '<br />');

  return out;
}

/**
 * Renders multi-paragraph Markdown blocks (<p> and <ul><li>).
 */
export function renderBlockMd(input?: string): string {
  if (!input) return '';
  const blocks = input
    .trim()
    .replace(/\r\n/g, '\n')
    .split(/\n{2,}/)
    .map((b) => b.trim())
    .filter(Boolean);

  return blocks
    .map((block) => {
      const lines = block.split('\n').map((l) => l.trim()).filter(Boolean);
      const isList = lines.length > 0 && lines.every((l) => /^[-*+]\s+/.test(l));
      if (isList) {
        const items = lines
          .map((l) => `<li>${renderInlineMd(l.replace(/^[-*+]\s+/, ''))}</li>`)
          .join('');
        return `<ul>${items}</ul>`;
      }
      return `<p>${renderInlineMd(block)}</p>`;
    })
    .join('');
}

/**
 * Splits a bullet-list or newline-separated Markdown field into individual rendered inline items.
 */
export function renderMdItems(input?: string): string[] {
  if (!input) return [];
  return input
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => line.trim().replace(/^[-*+]\s+/, ''))
    .filter(Boolean)
    .map((line) => renderInlineMd(line));
}

/**
 * Strips basic Markdown markers for plain-text metadata (e.g., <meta description>, alt tags).
 */
export function stripMd(input?: string): string {
  if (!input) return '';
  return input
    .replace(/<\/?(?:em|strong)>/gi, '')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[*_`]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}
