import asyncio
import threading
from mitmproxy import options
from mitmproxy.tools.dump import DumpMaster

def run_in_thread():
    async def _async_run_proxy():
        opts = options.Options(
            listen_host="127.0.0.1",
            listen_port=8080,
            ssl_insecure=True
        )
        master = DumpMaster(opts)
        print("Successfully created DumpMaster")
        
        # Stop after 2 seconds
        async def delayed_stop():
            await asyncio.sleep(2)
            master.shutdown()
        
        asyncio.create_task(delayed_stop())
        await master.run()
        print("Successfully ran DumpMaster")

    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(_async_run_proxy())
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"Exception: {e}")

if __name__ == "__main__":
    t = threading.Thread(target=run_in_thread)
    t.start()
    t.join()
