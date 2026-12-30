// markdownlint rejects null values for optional fields emitted by these rules.
module.exports = [
  require("markdownlint-rule-enhanced-proper-names/src/enhanced-proper-names.js"),
  require("markdownlint-rule-no-trailing-slash-in-links/src/no-trailing-slash-in-links.js"),
].map((rule) => ({
  ...rule,
  function(params, onError) {
    rule.function(params, (error) => {
      onError(Object.fromEntries(Object.entries(error).filter(([, value]) => value !== null)));
    });
  },
}));
