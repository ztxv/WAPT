import { setLook, useDark } from "../theme";

/** A sun that turns into a moon. The moon is the sun with a bite taken out. styles.css moves the pieces. */
export function ThemeButton() {
  const dark = useDark();
  return (
    <button
      className="sun"
      onClick={(event) => setLook(dark ? "light" : "dark", event.currentTarget)}
      aria-label={dark ? "Switch to light colors" : "Switch to dark colors"}
    >
      <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">
        <mask id="moon">
          <rect width="24" height="24" fill="white" />
          <circle className="bite" r="8.2" fill="black" />
        </mask>
        <circle className="core" cx="12" cy="12" fill="currentColor" mask="url(#moon)" />
        <path
          className="rays"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          d="M12 1.8v2.4M12 19.8v2.4M1.8 12h2.4M19.8 12h2.4M4.8 4.8l1.7 1.7M17.5 17.5l1.7 1.7M19.2 4.8l-1.7 1.7M6.5 17.5l-1.7 1.7"
        />
      </svg>
    </button>
  );
}
