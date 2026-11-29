import React from "react";
import { createRoot } from "react-dom/client";
import { Privacy } from "./Privacy";
import "./styles.css";

const el = document.getElementById("root");
if (el) {
  createRoot(el).render(
    <React.StrictMode>
      <Privacy />
    </React.StrictMode>,
  );
}
