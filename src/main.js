import { renderApp } from "./ui/app.js";
const root = document.querySelector("#app");
if (!root) throw new Error("Application root element was not found.");
renderApp(root);
