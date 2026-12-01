/**
 * @aithorized/openclaw — OpenClaw plugin that puts every tool call behind aithorized (signed human approval on a
 * phone). Registers a `before_tool_call` policy hook; OpenClaw loads it in its Gateway process.
 */
import { definePluginEntry } from 'openclaw/plugin-sdk/plugin-entry';
import { registerAithorized, type PluginApi } from './plugin.js';

export default definePluginEntry({
  id: 'aithorized',
  name: 'aithorized',
  description: 'Every tool call waits for a signed human approval on a phone, when your aithorized policy says so.',
  register(api) {
    registerAithorized(api as unknown as PluginApi);
  }
});
