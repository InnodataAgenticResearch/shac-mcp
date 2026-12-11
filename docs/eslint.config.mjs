import js from "@eslint/js";
import globals from "globals";

export default [
  { ignores: ["build/", ".docusaurus/", "node_modules/"] },
  js.configs.recommended,
  {
    files: ["**/*.mjs", "**/*.js"],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "module",
      globals: globals.node,
    },
    linterOptions: { reportUnusedDisableDirectives: "error" },
  },
];
