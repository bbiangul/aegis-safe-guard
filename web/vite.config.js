import { defineConfig } from 'vite'

// Relative base so the build works from any path, including a GitHub Pages project site.
export default defineConfig({ base: './', build: { target: 'es2022' } })
