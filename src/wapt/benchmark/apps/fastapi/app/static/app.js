const API = "/api";

async function call(path, options = {}) {
  const response = await fetch(`${API}${path}`, {
    headers: { "Content-Type": "application/json", ...options.headers },
    ...options,
  });
  if (response.status === 204) return null;
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Please check what you typed");
  return data;
}

function show(list, rows, describe) {
  list.replaceChildren(
    ...rows.map((row) => {
      const item = document.createElement("li");
      item.textContent = describe(row);
      return item;
    }),
  );
}

const search = document.querySelector("#search");
if (search) {
  const items = document.querySelector("#items");
  const load = async () => {
    const query = new URLSearchParams({ q: search.q.value });
    show(items, await call(`/items?${query}`), (item) => item.name);
  };
  search.addEventListener("submit", (event) => {
    event.preventDefault();
    load();
  });
  load();
  call("/loans").then(
    (loans) => show(document.querySelector("#loans"), loans, (loan) => `Item ${loan.item_id}, due ${loan.due}`),
    () => {},
  );
}

const login = document.querySelector("#login");
login?.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await call("/account/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": login.dataset.csrf },
      body: JSON.stringify({ email: login.email.value, password: login.password.value }),
    });
    location.assign("/");
  } catch (error) {
    login.querySelector("[role=alert]").textContent = error.message;
  }
});
