// Runs before the page is drawn, so it never flashes in the wrong colors. src/theme.ts does the rest.
try {
  const look = localStorage.getItem("wapt-look");
  if (look === "light" || look === "dark") document.documentElement.dataset.theme = look;
} catch {
  // Storage can be turned off. The page then matches the computer.
}
