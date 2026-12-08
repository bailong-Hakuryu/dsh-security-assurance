import { defineConfig } from 'tsdown'
import { typertPlugin } from '@deepseek-ai/dsh-typert-generator/tsdown'

const decorators = typertPlugin({ faces: ['host'] })

/**
 * Modules every supported Harness Web page seeds into its client module
 * table (`PLATFORM_MODULES` of `0.1.2-alpha.1` through `0.1.5-rc.3`). The
 * client bundle requires only these; everything else it uses is bundled.
 */
const HARNESS_PLATFORM_MODULES = new Set([
  'react',
  'react/jsx-runtime',
  'react-dom',
  'react-dom/client',
  '@deepseek-ai/cordis',
  '@deepseek-ai/dsh-client-store',
  '@deepseek-ai/dsh-client-ui-slots',
  '@deepseek-ai/dsh-client-ui-primitives',
])

/**
 * Bundle all Node/neutral public entries in one multi-entry graph so shared
 * internal modules (module-private authority WeakSets, harness-verification
 * ownership, and qualification symbols) live in one shared chunk under
 * `lib/chunks/` rather than being duplicated per entry.
 */
export default defineConfig([
  {
    entry: {
      index: 'lib/types/index.js',
      invariant: 'lib/types/invariant.js',
      contracts: 'lib/types/contracts.js',
      analyzer: 'lib/types/analyzer.js',
      conformance: 'lib/types/conformance.js',
      evaluation: 'lib/types/evaluation.js',
      'release-file-bindings': 'lib/types/release-file-bindings.js',
      'release-proof': 'lib/types/release-proof.js',
      'release-proof-output': 'lib/types/release-proof-output.js',
      'release-bind': 'lib/types/release-bind.js',
      'release-collect': 'lib/types/release-collect.js',
      'release-assemble': 'lib/types/release-assemble.js',
      'release-qualification': 'lib/types/release-qualification.js',
      'release-qualify': 'lib/types/release-qualify.js',
      'release-promotion': 'lib/types/release-promotion.js',
      'release-handoff': 'lib/types/release-handoff.js',
      tools: 'lib/types/tools.js',
      'control-plane-provider': 'lib/types/control-plane-provider.js',
      'host-repository-provider': 'lib/types/host-repository-provider.js',
      'workbench-remote': 'lib/types/workbench-remote.js',
      'workbench-local': 'lib/types/workbench-local.js',
    },
    outDir: 'lib',
    format: ['esm'],
    platform: 'node',
    target: 'es2024',
    fixedExtension: false,
    dts: false,
    clean: false,
    plugins: [{ ...decorators, writeBundle: undefined }],
    outputOptions: {
      chunkFileNames: 'chunks/[name]-[hash].js',
    },
  },
  {
    // Harness Web client module (ADRs 0321, 0322): the loader's lazy-CJS
    // factory artifact. Platform modules come from the page's module table;
    // the tool cards, the Workbench, and its strict Remote codecs are bundled.
    name: 'dsh-security-assurance/client',
    entry: { client: 'lib/types/web-client/index.js' },
    outDir: 'lib',
    format: 'cjs',
    platform: 'browser',
    target: 'es2022',
    dts: false,
    clean: false,
    deps: {
      neverBundle: (id: string) => HARNESS_PLATFORM_MODULES.has(id),
      alwaysBundle: (id: string) => !HARNESS_PLATFORM_MODULES.has(id),
    },
    outputOptions: {
      entryFileNames: 'client.js',
      banner: 'window.__ModuleLoader__.load({ id: "dsh-security-assurance", factory: (require) => {',
      intro: 'var module = { exports: {} }; var exports = module.exports;',
      footer: 'return module.exports; } });',
    },
  },
])
