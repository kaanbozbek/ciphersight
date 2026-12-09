/* eslint-disable react-refresh/only-export-components -- entry point, not hot-reloaded */
import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Card, Empty, Loading } from "./components/ui";
import { AppProvider } from "./context/AppContext";
import "./index.css";

const Overview = lazy(() => import("./pages/Overview"));
const Repositories = lazy(() => import("./pages/Repositories"));
const Findings = lazy(() => import("./pages/Findings"));
const Inventory = lazy(() => import("./pages/Inventory"));
const Timeline = lazy(() => import("./pages/Timeline"));
const Migration = lazy(() => import("./pages/Migration"));
const RiskMatrix = lazy(() => import("./pages/RiskMatrix"));
const Policies = lazy(() => import("./pages/Policies"));
const Reports = lazy(() => import("./pages/Reports"));
const Settings = lazy(() => import("./pages/Settings"));

function NotFound() {
  return (
    <Card>
      <Empty title="Page not found" action={<Link className="btn" to="/">Back to overview</Link>} />
    </Card>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AppProvider>
        <Layout>
          <Suspense fallback={<Loading />}>
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/repositories" element={<Repositories />} />
              <Route path="/findings" element={<Findings />} />
              <Route path="/inventory" element={<Inventory />} />
              <Route path="/timeline" element={<Timeline />} />
              <Route path="/migration" element={<Migration />} />
              <Route path="/risk-matrix" element={<RiskMatrix />} />
              <Route path="/policies" element={<Policies />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="*" element={<NotFound />} />
            </Routes>
          </Suspense>
        </Layout>
      </AppProvider>
    </BrowserRouter>
  </StrictMode>,
);
