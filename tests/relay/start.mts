// Runs the relay's own code in its local runtime, for `src/network/relay/tests`, with a stand-in for Google:
//
//   node tests/relay/start.mts <directory of the relay's code>
//
// Each line it prints is JSON: first `{ "port": … }`, then every push message that Google is asked to send. It ends when
// its standard input does.
import path from 'node:path';
import { setInterval } from 'node:timers';
import { pathToFileURL } from 'node:url';

const [directory] = process.argv.slice(2);
if (directory === undefined) throw new Error('The directory of the relay is missing');
const { deployed, startGoogle, startRelay } = await import(pathToFileURL(path.resolve(directory, 'test/stand-in.mts')).href);

const google = await startGoogle();
// The day's wakes end early if a test wants that.
const wakesToday = process.env['WAKES_TODAY'];
const daily = { ...deployed.daily, wakes: { all: Number(wakesToday), perNetwork: Number(wakesToday), perAddress: Number(wakesToday) } };
const relay = await startRelay({ google, settings: wakesToday === undefined ? {} : { daily } });
const print = (value: unknown): void => void process.stdout.write(`${JSON.stringify(value)}\n`);
print({ port: Number(relay.origin.port) });

const told = { messages: 0 };
const telling = setInterval(() => {
  for (const message of google.messages.slice(told.messages)) print(JSON.parse(message));
  told.messages = google.messages.length;
}, 20);

process.stdin.resume();
process.stdin.once('end', () => {
  clearInterval(telling);
  google.close();
  void relay.dispose().finally(() => process.exit());
});
