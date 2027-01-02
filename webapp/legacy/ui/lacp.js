import {attachControlLab} from "./native-control.js";

export function attachLacp(state,anchor,api,openProject){
  return attachControlLab(state,anchor,api,2,openProject);
}
