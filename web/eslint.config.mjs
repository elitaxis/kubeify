import query from "@tanstack/eslint-plugin-query"
import router from "@tanstack/eslint-plugin-router"
import jsxA11y from "eslint-plugin-jsx-a11y"
import react from "eslint-plugin-react"
import reactHooks from "eslint-plugin-react-hooks"
import tseslint from "typescript-eslint"

const config = [
  { ignores: ["out/**", "dist/**", "node_modules/**", "playwright-report/**", "test-results/**", "src/lib/api/schema.ts", "src/routeTree*.gen.ts"] },
  ...tseslint.configs.recommended,
  ...router.configs["flat/recommended"],
  ...query.configs["flat/recommended"],
  {
    files: ["**/*.{js,mjs,ts,tsx}"],
    plugins: { react, "react-hooks": reactHooks, "jsx-a11y": jsxA11y },
    languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } } },
    settings: { react: { version: "detect" } },
    rules: {
      ...react.configs.recommended.rules,
      ...reactHooks.configs.recommended.rules,
      // TypeScript and the JSX runtime cover these.
      "react/no-unknown-property": "off",
      "react/react-in-jsx-scope": "off",
      "react/prop-types": "off",
      "react/jsx-no-target-blank": "off",
      "jsx-a11y/aria-props": "warn",
      "jsx-a11y/aria-proptypes": "warn",
      "jsx-a11y/aria-unsupported-elements": "warn",
      "jsx-a11y/role-has-required-aria-props": "warn",
      "jsx-a11y/role-supports-aria-props": "warn",
      "@typescript-eslint/no-unused-vars": ["warn", { varsIgnorePattern: "^_", argsIgnorePattern: "^_" }],
      "@typescript-eslint/no-unused-expressions": "warn",
    },
  },
]

export default config
