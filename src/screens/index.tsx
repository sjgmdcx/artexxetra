import type { ComponentType } from "react";
import { Account, Groups, Policies, Roles, SignInSettingsScreen, Users } from "../areas/Access";
import { Alerts } from "../areas/Alerts";
import { Attacks } from "../areas/Attacks";
import { Blocks } from "../areas/Blocks";
import { Coverage } from "../areas/Coverage";
import { Fixes } from "../areas/Fixes";
import { HeldCalls } from "../areas/HeldCalls";
import { Hunt } from "../areas/Hunt";
import { Notifications } from "../areas/Notifications";
import { Replay } from "../areas/Replay";
import { Reports } from "../areas/Reports";
import { Rules } from "../areas/Rules";
import { Trail } from "../areas/Trail";
import type { Screen } from "../shell/nav";
import { LogSources, ProtectedAssets, Requests } from "./defensive";
import { Matched } from "./Matched";
import { Dashboard, Findings, Tasks, ToolExecution, Traffic } from "./offensive";
import { Overview } from "./Overview";
import { Pending } from "./Pending";

const pages: Record<string, ComponentType> = {
  "/offensive": Dashboard,
  "/offensive/matched": Matched,
  "/offensive/tasks": Tasks,
  "/offensive/findings": Findings,
  "/offensive/traffic": Traffic,
  "/offensive/tools": ToolExecution,
  "/defensive": Overview,
  "/defensive/matched": Matched,
  "/defensive/investigations": Attacks,
  "/defensive/alerts": Alerts,
  "/defensive/requests": Requests,
  "/defensive/actions": Blocks,
  "/defensive/approvals": HeldCalls,
  "/defensive/assets": ProtectedAssets,
  "/defensive/sources": LogSources,
  "/defensive/replay": Replay,
  "/defensive/coverage": Coverage,
  "/defensive/fixes": Fixes,
  "/defensive/hunt": Hunt,
  "/defensive/reports": Reports,
  "/settings/rules/defensive": Rules,
  "/settings/notifications/defensive": Notifications,
  "/settings/logs/defensive": Trail,
  "/settings/account": Account,
  "/settings/users": Users,
  "/settings/groups": Groups,
  "/settings/roles": Roles,
  "/settings/policies": Policies,
  "/settings/sign-in": SignInSettingsScreen,
};

export function Page({ screen }: { screen: Screen }) {
  const Live = pages[screen.path];
  return Live ? <Live /> : <Pending screen={screen} />;
}
