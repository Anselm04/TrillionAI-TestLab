import {closeSync, constants, openSync, lstatSync, realpathSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';

// The operator owns the database directory. Keep the lock in a different
// SQLite database so the supervisor can run normal journal transactions.
export function holdSqliteSupervisor(database, message) {
  const path = realpathSync(database) + '.supervisor-lock';
  let lock;
  try {
    // Closing a second descriptor on an already locked inode can release
    // process-owned POSIX locks. Open only when creating a new lock file.
    try {
      lstatSync(path);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      try {
        closeSync(openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600));
      } catch (createError) {
        if (createError.code !== 'EEXIST') throw createError;
      }
    }
    const identity = lstatSync(path);
    if (!identity.isFile() || identity.nlink !== 1 || identity.uid !== process.getuid() || (identity.mode & 0o022) !== 0) {
      throw Error('Protected supervisor lock required');
    }
    lock = new DatabaseSync(path);
    lock.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;');
    const current = lstatSync(path);
    if (current.dev !== identity.dev || current.ino !== identity.ino) throw Error('Supervisor lock changed');
  } catch (error) {
    lock?.close();
    throw Error(message, {cause: error});
  }
  return () => {
    if (!lock) return;
    lock.close();
    lock = null;
  };
}
