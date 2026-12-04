import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**", "coverage/**"] },
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" },
      ],
      // Filesystem access for user-supplied paths must go through src/safeFs.ts.
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["fs", "fs/*", "node:fs", "node:fs/*"],
              message: "filesystem access for user paths must go through src/safeFs.ts",
            },
          ],
        },
      ],
    },
  },
  {
    // safeFs.ts is the single filesystem boundary; config.ts reads the config file.
    files: ["src/safeFs.ts", "src/config.ts"],
    rules: { "no-restricted-imports": "off" },
  },
  {
    files: ["src/**/*.d.ts"],
    rules: { "@typescript-eslint/no-unused-vars": "off" },
  },
);
