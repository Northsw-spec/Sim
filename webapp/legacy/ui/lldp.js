import {attachControlLab} from "./native-control.js";

export function attachLldp(state,anchor,api,openProject){
  return attachControlLab(state,anchor,api,1,openProject);
}
