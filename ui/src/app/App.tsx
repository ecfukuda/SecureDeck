import { RouterProvider } from "react-router";
import { router } from "./routes";
import { ServiceProvider } from "./lib/service";

export default function App() {
  return (
    <ServiceProvider>
      <RouterProvider router={router} />
    </ServiceProvider>
  );
}
