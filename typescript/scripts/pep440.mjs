/** One release, spelled for each registry: npm's 0.2.0-dev.1 is PyPI's 0.2.0.dev1 (ci/release.py). */
export const asPep440 = (v) => v.replace(/-dev\.(\d+)$/, ".dev$1");
