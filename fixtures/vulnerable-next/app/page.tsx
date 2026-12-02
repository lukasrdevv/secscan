"use client";

export default function Page() {
  const html = "<img src=x onerror=alert(1)>";
  // planted dangerous patterns
  // eslint-disable-next-line react/no-danger
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
