import { siAnthropic, siClaude, siGithub, siGithubactions, siNpm, siOpenai, siPypi, siPython } from "simple-icons";
import { cx } from "./ui";

export function LogoMark({ size = 28, className }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" className={className} aria-hidden>
      <defs>
        <linearGradient id="fg-g" x1="10" y1="4" x2="54" y2="60" gradientUnits="userSpaceOnUse">
          <stop stopColor="#FFB08F" />
          <stop offset=".45" stopColor="#FF6A3D" />
          <stop offset="1" stopColor="#E8291F" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="15" fill="#141416" />
      <rect x=".75" y=".75" width="62.5" height="62.5" rx="14.25" stroke="#fff" strokeOpacity=".1" strokeWidth="1.5" />
      <path d="M32 9.5 14 16.4v13.1c0 11.6 7.6 20.6 18 24.9 10.4-4.3 18-13.3 18-24.9V16.4L32 9.5Z" fill="url(#fg-g)" />
      <path d="M25 22h15M25 22v20M25 31.5h10.5" stroke="#141416" strokeWidth="4.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Logo({ className, size = 26 }: { className?: string; size?: number }) {
  return (
    <span className={cx("inline-flex items-center gap-2", className)}>
      <LogoMark size={size} />
      <span className="text-[15px] font-semibold tracking-tight text-white">ForgeGuard</span>
    </span>
  );
}

type SI = { path: string; title: string };
const ICONS: Record<string, SI | null> = {
  claude: siClaude,
  anthropic: siAnthropic,
  github: siGithub,
  actions: siGithubactions,
  openai: siOpenai,
  python: siPython,
  npm: siNpm,
  pypi: siPypi,
  groq: null,
};

export function BrandIcon({ name, size = 18, className }: { name: keyof typeof ICONS | "mcp" | "cursor"; size?: number; className?: string }) {
  if (name === "mcp") {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" className={className} aria-hidden>
        <path d="M4 12.5 12.6 4a3 3 0 0 1 4.2 4.2L9.5 15.5" />
        <path d="M10.8 6.7 17.2 13a3 3 0 0 1 0 4.2l-3.1 3.1" />
        <path d="M14.8 10.6 9.4 16a3 3 0 0 1-4.2-4.2" />
      </svg>
    );
  }
  if (name === "cursor") {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden>
        <path d="M12 2 3 7v10l9 5 9-5V7l-9-5Zm0 2.3 6.6 3.7L12 11.7 5.4 8 12 4.3ZM5 9.7l6 3.4v6.6l-6-3.4V9.7Z" />
      </svg>
    );
  }
  const icon = ICONS[name];
  if (!icon) return <span className={className} style={{ width: size, height: size }} />;
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" className={className} aria-label={icon.title} role="img">
      <path d={icon.path} />
    </svg>
  );
}
