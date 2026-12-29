// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/key-transparency-memory",
    name: "createMemoryKeyTransparencyProvider",
  },
];
function inspect(input, { absent, unknown }) {
  function memoryTransparency(r) {
    r.callback("now", true);
  }
  memoryTransparency(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "key-transparency-memory diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
