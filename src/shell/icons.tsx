const paths = {
  dash: "M2 2h5v7H2zM9 2h5v4H9zM9 8h5v6H9zM2 11h5v3H2z",
  chat: "M2 3h12v8H7l-3 3v-3H2z",
  run: "M4 3l9 5-9 5z",
  find: "M7 2.5a4.5 4.5 0 100 9 4.5 4.5 0 000-9zM10.5 10.5L14 14",
  bug: "M5 6a3 3 0 016 0v4a3 3 0 01-6 0zM5 8H2M14 8h-3M5 11l-2 2M11 11l2 2M6 3L5 1.5M10 3l1-1.5",
  bell: "M4 11V7a4 4 0 018 0v4l1.5 1.5h-11zM6.5 14.5h3",
  traffic: "M1 8h3l2-5 4 10 2-5h3",
  term: "M3 4l4 4-4 4M9 12h4",
  stop: "M4 4h8v8H4z",
  rec: "M8 6a2 2 0 100 4 2 2 0 000-4zM4.5 4.5a5 5 0 000 7M11.5 4.5a5 5 0 010 7",
  asset: "M6 2h4v4H6zM2 10h4v4H2zM10 10h4v4h-4zM8 6v2M4 10V8h8v2",
  shield: "M8 1.5l5.5 2v4c0 3.5-2.3 6-5.5 7-3.2-1-5.5-3.5-5.5-7v-4z",
  ok: "M8 1.5l5.5 2v4c0 3.5-2.3 6-5.5 7-3.2-1-5.5-3.5-5.5-7v-4zM5.5 8l2 2 3.5-4",
  sync: "M13 6a5 5 0 00-9-1M3 10a5 5 0 009 1M4 2v3h3M12 14v-3H9",
  src: "M2 4c0-3 12-3 12 0s-12 3-12 0v8c0 3 12 3 12 0V4M2 8c0 3 12 3 12 0",
  folder: "M2 4h4l2 2h6v7H2z",
  replay: "M2 8h12M4 8l2-5 2 5M8 8l2 5 2-5",
  grid: "M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z",
  check: "M2 8.5l4 4 8-9",
  doc: "M4 2h8v12H4zM6 6l1 1 2.5-2.5M6 11h4",
  users: "M6 3a2.5 2.5 0 100 5 2.5 2.5 0 000-5zM1.5 13.5c.5-2.7 2.3-3.7 4.5-3.7s4 1 4.5 3.7M10.5 3.3a2.4 2.4 0 010 4.5M12 10c1.4.4 2.3 1.5 2.6 3.5",
  user: "M8 2.5a2.8 2.8 0 100 5.6 2.8 2.8 0 000-5.6zM2.5 14c.6-3 2.8-4.2 5.5-4.2s4.9 1.2 5.5 4.2",
  key: "M5.5 7.5a3 3 0 100 6 3 3 0 000-6zM7.7 8.3l5.8-5.8M11 5l2 2",
  lock: "M4 7h8v7H4zM5.5 7V5a2.5 2.5 0 015 0v2",
  llm: "M8 2a6 6 0 100 12A6 6 0 008 2zM6 5.5v5M10 5.5v5M6 8h4",
  agent: "M3 6h10v7H3zM8 6V3M6 9h.01M10 9h.01",
  mcp: "M6 2v4M10 2v4M4 6h8v2a4 4 0 01-8 0zM8 12v3",
  skill: "M7 2l1.5 4L13 7.5 8.5 9 7 13 5.5 9 1 7.5 5.5 6zM13 11v4M11 13h4",
  tool: "M10 2a4 4 0 00-3.5 5.5L2 12l2 2 4.5-4.5A4 4 0 0014 6l-2.5 2.5L9 7V4.5z",
  ban: "M8 2a6 6 0 100 12A6 6 0 008 2zM4 4l8 8",
  log: "M4 2h8v12H4zM6 5h4M6 8h4M6 11h2",
  cog: "M6.8 1.5h2.4l.4 1.8 1.3.7 1.8-.6 1.2 2.1-1.4 1.3v2.4l1.4 1.3-1.2 2.1-1.8-.6-1.3.7-.4 1.8H6.8l-.4-1.8-1.3-.7-1.8.6-1.2-2.1 1.4-1.3V6.8L2.1 5.5l1.2-2.1 1.8.6 1.3-.7zM8 6a2 2 0 100 4 2 2 0 000-4z",
  swap: "M3 5h9l-3-3M13 11H4l3 3",
  back: "M9.5 3l-5 5 5 5",
  more: "M3 8h.01M8 8h.01M13 8h.01",
  sun: "M8 5a3 3 0 100 6 3 3 0 000-6zM8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3 3l1 1M12 12l1 1M13 3l-1 1M4 12l-1 1",
  moon: "M13.5 9.8A5.8 5.8 0 016.2 2.5a5.8 5.8 0 107.3 7.3z",
};

export type IconName = keyof typeof paths;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}
