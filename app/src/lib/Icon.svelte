<script lang="ts" module>
  // Lean inline icons (no icon library needed)
  const paths: Record<string, string> = {
    dashboard: 'M3 13h8V3H3zm10 8h8V11h-8zM3 21h8v-6H3zm10-18v6h8V3z',
    scan: 'M12 2a10 10 0 1 0 10 10M12 6a6 6 0 1 0 6 6m-6-2a2 2 0 1 0 2 2l7-7',
    audit: 'M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5zm-1 14-4-4 1.4-1.4 2.6 2.6 5.6-5.6L18 9z',
    quarantine: 'M21 8 12 3 3 8v8l9 5 9-5zM3 8l9 5 9-5M12 13v8',
    database: 'M12 3c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3zm8 3v6c0 1.7-3.6 3-8 3s-8-1.3-8-3V6m16 6v6c0 1.7-3.6 3-8 3s-8-1.3-8-3v-6',
    settings: 'M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zm7.4-2.5.1-1-.1-1 2.1-1.6-2-3.5-2.5 1a7 7 0 0 0-1.7-1L15 3h-4l-.4 2.6a7 7 0 0 0-1.7 1l-2.5-1-2 3.5L6.5 11l-.1 1 .1 1-2.1 1.6 2 3.5 2.5-1a7 7 0 0 0 1.7 1L11 21h4l.4-2.6a7 7 0 0 0 1.7-1l2.5 1 2-3.5z',
    play: 'M7 4v16l13-8z',
    pause: 'M7 4h4v16H7zm6 0h4v16h-4z',
    stop: 'M6 6h12v12H6z',
    folder: 'M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
    check: 'm5 12 5 5L20 7',
    alert: 'M12 3 2 21h20zm0 6v5m0 3v.01',
    x: 'M6 6l12 12M18 6 6 18',
    refresh: 'M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7',
    download: 'M12 3v12m0 0-5-5m5 5 5-5M4 21h16',
    upload: 'M12 21V9m0 0-5 5m5-5 5 5M4 3h16',
    restore: 'M3 12a9 9 0 1 0 3-6.7L3 8m0-5v5h5',
    trash: 'M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13',
    bolt: 'M13 2 4 14h7l-1 8 9-12h-7z',
    leaf: 'M5 21c0-9 5-15 15-16-1 10-7 15-15 16zm0 0 8-8',
    gauge: 'M12 14l4-4M4 18a9 9 0 1 1 16 0',
    info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zm0-11v6m0-9v.01',
    plus: 'M12 5v14M5 12h14',
    wifi: 'M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0M12 19.5v.01',
    router: 'M4 14h16v6H4zM8 17h.01M12 17h.01M8 14l-2-8m10 8 2-8',
    lock: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4',
    phone: 'M7 2h10v20H7zM11 18h2',
    printer: 'M6 9V3h12v6M6 18H4v-7h16v7h-2M6 14h12v7H6z',
    camera: 'M3 7h4l2-3h6l2 3h4v13H3zM12 17a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
    tv: 'M3 5h18v12H3zM8 21h8',
    server: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01',
    pc: 'M3 4h18v12H3zM8 20h8M12 16v4',
    globe: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20',
    chip: 'M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4',
    arrows: 'M7 17 17 7M9 7h8v8',
    key: 'M15 7a4 4 0 1 1-3.5 6L4 20.5V17h3v-3h3l1.5-1.5A4 4 0 0 1 15 7z',
  };
  /** Raw 24×24 stroke paths, e.g. for drawing inside another SVG. */
  export const iconPaths = paths;
</script>

<script lang="ts">
  let { name, size = 20, stroke = 2 }: { name: string; size?: number; stroke?: number } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width={stroke}
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  <path d={paths[name] ?? ''} />
</svg>
