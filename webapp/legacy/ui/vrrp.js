import {attachControlLab} from "./native-control.js";

export function attachVrrp(state,anchor,api,openProject){
  return attachControlLab(state,anchor,api,3,openProject);
}
