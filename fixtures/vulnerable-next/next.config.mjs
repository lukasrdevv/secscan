/** Intentionally weak config for secscan fixture tests. */
export default {
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "Content-Security-Policy",
            value: "default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
          },
        ],
      },
    ];
  },
};
