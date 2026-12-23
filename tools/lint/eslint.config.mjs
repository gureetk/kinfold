// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
// Three rules that find mistakes, and none about style.
import globals from 'globals';

const rules = {
  'no-unused-vars': 'error',
  'no-undef': 'error',
  eqeqeq: ['error', 'always', { null: 'ignore' }],
};
const languageOptions = names => ({ ecmaVersion: 2025, sourceType: 'module', globals: names });

// What runs in a page may use only what browsers have; the tests and the reference also run in Node.
const PAGES = ['server/internal/webmap/static/**', 'server/internal/api/viewer/**', 'reference/js/kinfold.mjs'];
const TESTS = ['**/*_test.mjs'];

export default [
  // MapLibre and PMTiles, as their projects publish them, and the tools' own packages.
  { ignores: ['server/internal/api/viewer/maplibre-gl*.mjs', 'server/internal/api/viewer/pmtiles.js', '**/node_modules/**', '**/build/**'] },
  { files: ['**/*.js', '**/*.mjs'], ignores: PAGES, rules, languageOptions: languageOptions({ ...globals.node, ...globals.browser }) },
  { files: PAGES, ignores: TESTS, rules, languageOptions: languageOptions(globals.browser) },
  { files: TESTS, rules, languageOptions: languageOptions({ ...globals.node, ...globals.browser }) },
];
