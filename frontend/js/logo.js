/* Reusable animated logo: eye (Drishti) + shield + scan lines + rotating rings. Usage: DD.logo(48) */
DD.logo = function (size, opts) {
  opts = opts || {};
  const id = "g" + Math.random().toString(36).slice(2, 7);
  return `<svg class="dd-logo" width="${size || 48}" height="${size || 48}" viewBox="0 0 120 120" role="img" aria-label="Dhokha Drishti logo" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="${id}a" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#22e6ff"/><stop offset="1" stop-color="#3b82ff"/></linearGradient>
    <linearGradient id="${id}b" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff2e4d"/><stop offset="1" stop-color="#ff7a3d"/></linearGradient>
    <clipPath id="${id}c"><path d="M60 20 L94 32 V58 C94 80 80 94 60 102 C40 94 26 80 26 58 V32 Z"/></clipPath>
  </defs>
  <g class="ring-o"><circle cx="60" cy="60" r="56" fill="none" stroke="url(#${id}a)" stroke-width="1.4" stroke-dasharray="4 7" opacity=".8"/></g>
  <g class="ring-i"><circle cx="60" cy="60" r="49" fill="none" stroke="#ff2e4d" stroke-width="1" stroke-dasharray="26 14 4 14" opacity=".7"/></g>
  <path class="glow" d="M60 20 L94 32 V58 C94 80 80 94 60 102 C40 94 26 80 26 58 V32 Z" fill="rgba(34,230,255,.07)" stroke="url(#${id}a)" stroke-width="3" stroke-linejoin="round"/>
  <g clip-path="url(#${id}c)">
    <path d="M30 60 Q60 36 90 60 Q60 84 30 60 Z" fill="#050914" stroke="url(#${id}b)" stroke-width="3"/>
    <g class="iris"><circle cx="60" cy="60" r="12" fill="url(#${id}a)"/><circle cx="60" cy="60" r="5.5" fill="#04060c"/><circle cx="64" cy="56" r="2.2" fill="#fff"/></g>
    <rect class="scanline" x="26" y="59" width="68" height="2.4" rx="1.2" fill="#22e6ff" opacity=".9"/>
  </g>
  <circle cx="60" cy="14" r="2.5" fill="#ff2e4d"/><circle cx="106" cy="60" r="2" fill="#22e6ff"/><circle cx="14" cy="60" r="2" fill="#22e6ff"/>
</svg>`;
};
