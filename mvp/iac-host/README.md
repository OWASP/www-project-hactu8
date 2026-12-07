# React + TypeScript + Vite

Run this guide's commands from `mvp/iac-host/` in the repository.

## Reading the console

Collapse the navigation, learning path, or results list using their controls; their individual preferences are saved in this browser. Focus mode compacts the header, temporarily collapses those panels while the Assistant stays available. Double-click the header to toggle focus mode as well. Expanding a panel while in focus mode keeps the compact header; leaving focus mode restores the layout you had before.

Every side panel (Navigation, Labs or Results, Assistant) uses the same toolbar row: one height, one button size and one label style, from `src/components/PanelToolbar.tsx`. To add a toolbar action, render another `ToolbarButton` inside `PanelToolbar`.

The view-header icons offer actions appropriate to the current selection; hover or focus them for their labels. Running a lab from Learn opens the Run setup; cloud runs still require spend confirmation. Assistant analysis of a selected result uses the existing chat consent flow. The Assistant's maximize control fills the browser viewport; restore it with the same control or Escape.

Assistant replies show a time and a toolbar: copy, good or bad rating, and regenerate on the last reply (a cloud model still asks for spend confirmation). Ratings are stored only in this browser's chat data (localStorage) and are never sent to a server. The message box grows with your text; Enter sends and Shift+Enter adds a line.

Settings has an Appearance section with ten themes: System (follows the OS), Dark, Light, Terminal, Solarized Dark, Solarized Light, Dracula, Nord, Gruvbox and High contrast. Text and accent pairs in the added palettes are at least 4.5:1. The choice is saved in this browser and applied as a `data-theme` attribute on the page; palettes live in `src/index.css` and the theme list in `src/themes.ts`.

This template provides a minimal setup to get React working in Vite with HMR and some ESLint rules.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Babel](https://babeljs.io/) for Fast Refresh
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/) for Fast Refresh

## Expanding the ESLint configuration

If you are developing a production application, we recommend updating the configuration to enable type-aware lint rules:

```js
export default tseslint.config([
  globalIgnores(['dist']),
  {
    files: ['**/*.{ts,tsx}'],
    extends: [
      // Other configs...

      // Remove tseslint.configs.recommended and replace with this
      ...tseslint.configs.recommendedTypeChecked,
      // Alternatively, use this for stricter rules
      ...tseslint.configs.strictTypeChecked,
      // Optionally, add this for stylistic rules
      ...tseslint.configs.stylisticTypeChecked,

      // Other configs...
    ],
    languageOptions: {
      parserOptions: {
        project: ['./tsconfig.node.json', './tsconfig.app.json'],
        tsconfigRootDir: import.meta.dirname,
      },
      // other options...
    },
  },
])
```

You can also install [eslint-plugin-react-x](https://github.com/Rel1cx/eslint-react/tree/main/packages/plugins/eslint-plugin-react-x) and [eslint-plugin-react-dom](https://github.com/Rel1cx/eslint-react/tree/main/packages/plugins/eslint-plugin-react-dom) for React-specific lint rules:

```js
// eslint.config.js
import reactX from 'eslint-plugin-react-x'
import reactDom from 'eslint-plugin-react-dom'

export default tseslint.config([
  globalIgnores(['dist']),
  {
    files: ['**/*.{ts,tsx}'],
    extends: [
      // Other configs...
      // Enable lint rules for React
      reactX.configs['recommended-typescript'],
      // Enable lint rules for React DOM
      reactDom.configs.recommended,
    ],
    languageOptions: {
      parserOptions: {
        project: ['./tsconfig.node.json', './tsconfig.app.json'],
        tsconfigRootDir: import.meta.dirname,
      },
      // other options...
    },
  },
])
```
