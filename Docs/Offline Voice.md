# Offline Voice for the Advisor

Talk to the Advisor and hear it answer in a natural voice, with nothing you say or
hear leaving the PC.

| Job | Program | Where it runs |
|---|---|---|
| Listening (speech to text) | [whisper.cpp](https://github.com/ggml-org/whisper.cpp) with the Whisper `base.en` model | This PC |
| Answering | The Advisor as usual: your local Ollama model, or the offline rules | This PC |
| Speaking (text to speech) | [Piper](https://github.com/rhasspy/piper) with the "Lessac" high-quality English voice | This PC |

Ollama models can't hear or speak by themselves; they only handle text. So listening
and speaking are done by these two small programs, and Ollama stays the "brain".

## Install

Settings → **AI & Live Voice Conversation** → **Install offline voice** (about 197 MB).

- A normal PowerShell window opens and shows each download. It needs no admin rights.
- Every file comes from the project's own release page (github.com or huggingface.co)
  at a fixed version. Each one is checked against the SHA-256 fingerprint written in
  `Engine/Offline Voice.ps1` before it's kept. If any file doesn't match, it's
  deleted and the install stops.
- Everything goes in `Tools\Offline Voice`. To remove it, delete that folder.
- When the window says it's installed, click **Check again**.

## Use it

Click **🗣️ Conversation** in the Advisor, then just talk. It stops listening by
itself when you pause, writes down what you said, answers, reads the answer aloud,
and listens again. Talking while it speaks cuts it off. Click **End conversation**,
or stay quiet twice, to stop. **🎤 Talk** does a single question.

The **Speed** slider in Settings also sets the Piper voice's speed. To go back to
the browser's voice features, untick **Offline natural voice**.

## Privacy

- The microphone audio is sent only to the toolkit server on `127.0.0.1`. It's
  saved to a temporary file, whisper.cpp reads it, and then it's deleted.
- The spoken reply is made into a temporary WAV file, sent back to the page and deleted.
- The audio is checked first: it must be 16 kHz mono 16-bit WAV, no longer than 30 seconds.
- Only Owner Mode can use these routes. Guest Mode gets 403.

## Windows Smart App Control

whisper.cpp and Piper are open-source builds without a code-signing certificate.
If Smart App Control is on, Windows may block them, and the Advisor says so. The
browser's voice features still work.
