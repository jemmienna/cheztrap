"""Import this before home.py: tests get their own empty usage file and no per-person limit
or cache, so they never touch the real one.
The spending cap stays on, which also protects the tests that call OpenAI."""
import atexit, os, shutil, tempfile

folder = tempfile.mkdtemp()
atexit.register(shutil.rmtree, folder, ignore_errors=True)
os.environ.update(USAGE_DB=os.path.join(folder, "usage.db"), WEBSITE_CHECKS_PER_DAY="100000", EXTENSION_CHECKS_PER_DAY="100000",
                  CACHE_HOURS="0")
