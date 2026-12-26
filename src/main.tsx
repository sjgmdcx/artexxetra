import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./brand/fonts.css";
import "./brand/tokens.css";
import "./app.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
