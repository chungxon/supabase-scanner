import React from "react";
import { createRoot } from "react-dom/client";
import { Landing } from "./Landing";
import "./styles.css";

const el = document.getElementById("root");
if (el) {
  createRoot(el).render(
    <React.StrictMode>
      <Landing />
    </React.StrictMode>,
  );
}
