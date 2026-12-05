import { createHashRouter } from "react-router";
import { Layout } from "./components/Layout";
import { Dashboard } from "./components/Dashboard";
import { DNSAdBlock } from "./components/DNSAdBlock";
import { ThreatIntelligence } from "./components/ThreatIntelligence";
import { FocusMode } from "./components/FocusMode";
import { Firewall } from "./components/Firewall";
import { SystemStatus } from "./components/SystemStatus";

// HashRouter: o app é carregado via file:// dentro do Electron,
// onde rotas baseadas em caminho (BrowserRouter) não funcionam.
export const router = createHashRouter([
  {
    path: "/",
    Component: Layout,
    children: [
      { index: true, Component: Dashboard },
      { path: "dns", Component: DNSAdBlock },
      { path: "threats", Component: ThreatIntelligence },
      { path: "focus", Component: FocusMode },
      { path: "firewall", Component: Firewall },
      { path: "system", Component: SystemStatus },
    ],
  },
]);
