// shac-mcp docs. Strict: any broken link, markdown link, or anchor fails the build.
const repo = "https://github.com/InnodataAgenticResearch/shac-mcp";

export default {
  title: "shac-mcp",
  tagline: "Turn code-review mistakes into permanent Starlark repo checks",
  url: "http://127.0.0.1:3000",
  baseUrl: "/",
  onBrokenLinks: "throw",
  onBrokenAnchors: "throw",
  markdown: {
    format: "detect",
    hooks: { onBrokenMarkdownLinks: "throw" },
  },
  presets: [
    [
      "classic",
      {
        docs: {
          path: "content",
          routeBasePath: "/",
          sidebarPath: "./sidebars.mjs",
          editUrl: `${repo}/edit/main/docs/`,
        },
        blog: false,
      },
    ],
  ],
  themeConfig: {
    navbar: {
      title: "shac-mcp",
      items: [{ href: repo, label: "GitHub", position: "right" }],
    },
    colorMode: { respectPrefersColorScheme: true },
  },
};
