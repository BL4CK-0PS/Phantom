import type { ReactNode } from 'react';

export interface CommandTextProps {
  /** Raw command text from a sensor. Attacker-controlled: rendered as text only. */
  text: string;
}

const NAMED_CONTROLS: Record<string, { symbol: string; name: string }> = {
  '\n': { symbol: '↵', name: 'newline' },
  '\t': { symbol: '⇥', name: 'tab' },
  '\r': { symbol: '␍', name: 'carriage return' },
};

/**
 * Renders a command exactly as recorded, as text.
 *
 * React escapes text nodes, so no HTML from telemetry is ever executed. Control
 * characters are shown as visible symbols with a spoken name so a hidden
 * newline or escape sequence cannot masquerade as harmless text.
 */
export function CommandText({ text }: CommandTextProps) {
  const nodes: ReactNode[] = [];
  let plain = '';
  let key = 0;

  const flush = () => {
    if (plain) {
      nodes.push(plain);
      plain = '';
    }
  };

  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    const isControl = code < 0x20 || code === 0x7f;
    if (!isControl) {
      plain += char;
      continue;
    }

    flush();
    key += 1;
    const named = NAMED_CONTROLS[char];
    const symbol = named?.symbol ?? String.fromCodePoint(0x2400 + code);
    const name =
      named?.name ?? `control character U+${code.toString(16).toUpperCase().padStart(4, '0')}`;
    nodes.push(
      <span key={`control-${key}`}>
        <span className="command-text__control" aria-hidden="true">
          {symbol}
        </span>
        <span className="sr-only"> [{name}] </span>
      </span>,
    );
  }
  flush();

  return (
    <code className="command-text" data-testid="command-text">
      {nodes}
    </code>
  );
}
