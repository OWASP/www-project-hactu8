import { getDefaultProviderConfig, loadModelProviderState } from './modelProviderService';

const SPEND_CONSENT_KEY = 'hactu8-assistant-spend-consent';

export function confirmAssistantSpend(): boolean {
  const config = getDefaultProviderConfig(loadModelProviderState());
  const consent = JSON.stringify(config
    ? [config.id, config.providerId, config.model, config.updatedAt ?? '']
    : ['server-default']);
  try {
    if (sessionStorage.getItem(SPEND_CONSENT_KEY) !== consent) {
      const approved = window.confirm(
        'Allow messages, conversation history, and selected or retrieved context to be sent to this model for this browser tab session? Model usage may incur charges. You will be asked again if the model settings change.',
      );
      if (!approved) return false;
      sessionStorage.setItem(SPEND_CONSENT_KEY, consent);
    }
  } catch (error) {
    console.error('Unable to remember assistant spend approval:', error);
    throw new Error('Unable to remember approval. Enable session storage and try again.');
  }
  return true;
}
