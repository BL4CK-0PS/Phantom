#!/usr/bin/env node
/**
 * Verifies WCAG 2.2 AA contrast for the design tokens in src/index.css.
 *
 * - Text (including badge text on its tinted background): 4.5:1
 * - UI parts and graphical objects (borders, focus rings): 3:1
 *
 * Run with `npm run check:contrast`. Fails with a non-zero exit status.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const cssPath = resolve(here, '../src/index.css');
const css = readFileSync(cssPath, 'utf8');

function block(selector) {
  const start = css.indexOf(selector);
  if (start === -1) throw new Error(`Missing selector ${selector} in index.css`);
  const open = css.indexOf('{', start);
  const close = css.indexOf('}', open);
  return css.slice(open + 1, close);
}

function parseVars(body) {
  const vars = {};
  for (const match of body.matchAll(/--([\w-]+)\s*:\s*([^;]+);/g)) {
    vars[match[1]] = match[2].trim();
  }
  return vars;
}

const light = parseVars(block(':root {'));
const dark = { ...light, ...parseVars(block("[data-theme='dark'] {")) };

function toRgb(hex) {
  const value = hex.replace('#', '');
  if (!/^[0-9a-f]{6}$/i.test(value)) throw new Error(`Expected a 6-digit hex colour, got ${hex}`);
  return [0, 2, 4].map((offset) => Number.parseInt(value.slice(offset, offset + 2), 16));
}

function luminance([r, g, b]) {
  const channel = (value) => {
    const c = value / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrast(a, b) {
  const [hi, lo] = [luminance(toRgb(a)), luminance(toRgb(b))].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

/** Mirrors CSS `color-mix(in srgb, fg 12%, bg)` closely enough for AA checks. */
function tint(fg, bg, amount) {
  const f = toRgb(fg);
  const b = toRgb(bg);
  const mixed = f.map((value, index) => Math.round(value * amount + b[index] * (1 - amount)));
  return `#${mixed.map((value) => value.toString(16).padStart(2, '0')).join('')}`;
}

const TEXT = 4.5;
const UI = 3;

const pairs = [];
const add = (theme, label, fg, bg, min) => pairs.push({ theme, label, fg, bg, min });

for (const [theme, vars] of [
  ['light', light],
  ['dark', dark],
]) {
  const surfaces = ['surface', 'surface-raised', 'surface-inset'];
  for (const surface of surfaces) {
    add(theme, `text on ${surface}`, vars.text, vars[surface], TEXT);
    add(theme, `text-muted on ${surface}`, vars['text-muted'], vars[surface], TEXT);
  }

  add(theme, 'border against surface-raised', vars.border, vars['surface-raised'], UI);
  add(theme, 'border against surface', vars.border, vars.surface, UI);
  add(theme, 'focus ring against surface', vars.focus, vars.surface, UI);
  add(theme, 'focus ring against surface-raised', vars.focus, vars['surface-raised'], UI);
  add(
    theme,
    'graph edge observed/inferred against surface',
    vars['evidence-inferred'],
    vars.surface,
    UI,
  );
  add(theme, 'graph edge predicted against surface', vars['evidence-predicted'], vars.surface, UI);
  add(
    theme,
    'graph edge correlated against surface',
    vars['evidence-correlated'],
    vars.surface,
    UI,
  );
  add(theme, 'graph edge policy against surface', vars['risk-high'], vars.surface, UI);
  add(theme, 'graph edge action against surface', vars['action-success'], vars.surface, UI);

  const badgeGroups = [
    ['evidence-observed', 0.12],
    ['evidence-inferred', 0.12],
    ['evidence-predicted', 0.12],
    ['evidence-correlated', 0.12],
    ['context', 0.12],
    ['risk-low', 0.12],
    ['risk-medium', 0.12],
    ['risk-high', 0.12],
    ['risk-critical', 0.12],
    ['action-success', 0.12],
    ['action-failed', 0.12],
    ['action-uncertain', 0.12],
    ['action-rejected', 0.12],
  ];

  for (const [token, amount] of badgeGroups) {
    add(theme, `${token} on surface-raised`, vars[token], vars['surface-raised'], TEXT);
    add(
      theme,
      `${token} on its 12% tint`,
      vars[token],
      tint(vars[token], vars['surface-raised'], amount),
      TEXT,
    );
  }

  for (const token of [
    'confidence',
    'sensor-ok',
    'sensor-degraded',
    'sensor-down',
    'action-success',
    'action-failed',
    'action-uncertain',
    'action-rejected',
  ]) {
    add(theme, `${token} on surface-raised`, vars[token], vars['surface-raised'], TEXT);
  }
}

const failures = [];
for (const { theme, label, fg, bg, min } of pairs) {
  const ratio = contrast(fg, bg);
  const ok = ratio >= min;
  if (!ok) failures.push({ theme, label, fg, bg, min, ratio });
}

for (const failure of failures) {
  console.error(
    `FAIL ${failure.theme.padEnd(5)} ${failure.label}: ${failure.ratio.toFixed(2)}:1 ` +
      `(${failure.fg} on ${failure.bg}, needs ${failure.min}:1)`,
  );
}

console.log(
  `Checked ${pairs.length} colour pairs (${new Set(pairs.map((pair) => pair.theme)).size} themes): ` +
    `${pairs.length - failures.length} pass, ${failures.length} fail.`,
);

if (failures.length > 0) process.exitCode = 1;
