"""
Database management module for the Bitcoin puzzle solver.
Handles SQLite database operations for puzzles, progress tracking, solutions, and checkpoints.
"""

import sqlite3
import json
import time
import logging
from typing import Optional, Dict, List, Tuple, Any

logger = logging.getLogger(__name__)


class Database:
    """Manages all database operations for the puzzle solver."""

    def __init__(self, db_path: str = 'puzzle_solver.db'):
        """
        Initialize database connection and create tables if they don't exist.

        Args:
            db_path: Path to the SQLite database file
        """
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row  # Enable column access by name
        self.create_tables()
        logger.info(f"Database initialized at {db_path}")

    def create_tables(self) -> None:
        """Create all required database tables if they don't exist."""
        with self.conn:
            # Puzzles table
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS puzzles (
                    id INTEGER PRIMARY KEY,
                    bit_level INTEGER NOT NULL,
                    min_range TEXT NOT NULL,
                    max_range TEXT NOT NULL,
                    target_address TEXT NOT NULL,
                    hash160 TEXT,
                    status TEXT DEFAULT 'unsolved',
                    created_at REAL DEFAULT (strftime('%s', 'now')),
                    updated_at REAL DEFAULT (strftime('%s', 'now'))
                )
            ''')

            # Search progress table
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS search_progress (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    puzzle_id INTEGER NOT NULL,
                    worker_id INTEGER NOT NULL,
                    last_key_checked TEXT NOT NULL,
                    keys_checked INTEGER NOT NULL,
                    timestamp REAL DEFAULT (strftime('%s', 'now')),
                    FOREIGN KEY(puzzle_id) REFERENCES puzzles(id)
                )
            ''')

            # Solutions table
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS solutions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    puzzle_id INTEGER NOT NULL,
                    private_key_hex TEXT NOT NULL,
                    private_key_dec TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    address TEXT NOT NULL,
                    verified_at REAL DEFAULT (strftime('%s', 'now')),
                    FOREIGN KEY(puzzle_id) REFERENCES puzzles(id)
                )
            ''')

            # Checkpoints table
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS checkpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    puzzle_id INTEGER,
                    worker_id INTEGER,
                    data TEXT NOT NULL,
                    timestamp REAL DEFAULT (strftime('%s', 'now'))
                )
            ''')

            # Create indexes for better query performance
            self.conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_puzzles_status
                ON puzzles(status)
            ''')

            self.conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_search_progress_puzzle
                ON search_progress(puzzle_id, timestamp)
            ''')

            self.conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_solutions_puzzle
                ON solutions(puzzle_id)
            ''')

            self.conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_checkpoints_timestamp
                ON checkpoints(timestamp DESC)
            ''')

        logger.info("Database tables created successfully")

    def add_puzzle(self, puzzle_id: int, bit_level: int, min_range: int,
                   max_range: int, target_address: str, hash160: Optional[str] = None) -> bool:
        """
        Add a new puzzle to the database.

        Args:
            puzzle_id: Unique puzzle identifier
            bit_level: Bit level of the puzzle
            min_range: Minimum range for private key search
            max_range: Maximum range for private key search
            target_address: Target Bitcoin address
            hash160: Optional hash160 value

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.conn:
                self.conn.execute('''
                    INSERT OR REPLACE INTO puzzles
                    (id, bit_level, min_range, max_range, target_address, hash160, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'unsolved')
                ''', (puzzle_id, bit_level, str(min_range), str(max_range), target_address, hash160))
            logger.info(f"Added puzzle {puzzle_id} (bit level {bit_level})")
            return True
        except Exception as e:
            logger.error(f"Error adding puzzle {puzzle_id}: {e}")
            return False

    def get_unsolved_puzzles(self) -> List[sqlite3.Row]:
        """
        Retrieve all unsolved puzzles.

        Returns:
            List of unsolved puzzle rows
        """
        with self.conn:
            cursor = self.conn.execute('''
                SELECT * FROM puzzles
                WHERE status = 'unsolved'
                ORDER BY bit_level ASC
            ''')
            return cursor.fetchall()

    def get_puzzle_by_id(self, puzzle_id: int) -> Optional[sqlite3.Row]:
        """
        Get a specific puzzle by ID.

        Args:
            puzzle_id: The puzzle ID to retrieve

        Returns:
            Puzzle row or None if not found
        """
        with self.conn:
            cursor = self.conn.execute('SELECT * FROM puzzles WHERE id = ?', (puzzle_id,))
            return cursor.fetchone()

    def get_next_puzzle(self) -> Optional[sqlite3.Row]:
        """
        Get the next unsolved puzzle (lowest bit level).

        Returns:
            Next puzzle row or None if no unsolved puzzles
        """
        with self.conn:
            cursor = self.conn.execute('''
                SELECT * FROM puzzles
                WHERE status = 'unsolved'
                ORDER BY bit_level ASC
                LIMIT 1
            ''')
            return cursor.fetchone()

    def update_puzzle_status(self, puzzle_id: int, status: str) -> bool:
        """
        Update the status of a puzzle.

        Args:
            puzzle_id: The puzzle ID
            status: New status (e.g., 'unsolved', 'solving', 'solved')

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.conn:
                self.conn.execute('''
                    UPDATE puzzles
                    SET status = ?, updated_at = ?
                    WHERE id = ?
                ''', (status, time.time(), puzzle_id))
            logger.info(f"Updated puzzle {puzzle_id} status to '{status}'")
            return True
        except Exception as e:
            logger.error(f"Error updating puzzle {puzzle_id} status: {e}")
            return False

    def save_progress(self, puzzle_id: int, worker_id: int,
                     last_key_checked: int, keys_checked: int) -> bool:
        """
        Save search progress for a worker.

        Args:
            puzzle_id: The puzzle being worked on
            worker_id: The worker ID
            last_key_checked: Last private key checked
            keys_checked: Total keys checked by this worker

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.conn:
                self.conn.execute('''
                    INSERT INTO search_progress
                    (puzzle_id, worker_id, last_key_checked, keys_checked, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                ''', (puzzle_id, worker_id, str(last_key_checked), keys_checked, time.time()))
            return True
        except Exception as e:
            logger.error(f"Error saving progress for puzzle {puzzle_id}, worker {worker_id}: {e}")
            return False

    def get_latest_progress(self, puzzle_id: int, worker_id: int) -> Optional[sqlite3.Row]:
        """
        Get the latest progress for a specific puzzle and worker.

        Args:
            puzzle_id: The puzzle ID
            worker_id: The worker ID

        Returns:
            Latest progress row or None
        """
        with self.conn:
            cursor = self.conn.execute('''
                SELECT * FROM search_progress
                WHERE puzzle_id = ? AND worker_id = ?
                ORDER BY timestamp DESC
                LIMIT 1
            ''', (puzzle_id, worker_id))
            return cursor.fetchone()

    def save_solution(self, puzzle_id: int, private_key_hex: str,
                     private_key_dec: int, public_key: str, address: str) -> bool:
        """
        Save a found solution.

        Args:
            puzzle_id: The puzzle ID
            private_key_hex: Private key in hex format
            private_key_dec: Private key in decimal format
            public_key: Public key in hex format
            address: Bitcoin address

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.conn:
                self.conn.execute('''
                    INSERT INTO solutions
                    (puzzle_id, private_key_hex, private_key_dec, public_key, address, verified_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (puzzle_id, private_key_hex, str(private_key_dec), public_key, address, time.time()))

                # Update puzzle status to solved
                self.conn.execute('''
                    UPDATE puzzles
                    SET status = 'solved', updated_at = ?
                    WHERE id = ?
                ''', (time.time(), puzzle_id))

            logger.info(f"Solution saved for puzzle {puzzle_id}")
            return True
        except Exception as e:
            logger.error(f"Error saving solution for puzzle {puzzle_id}: {e}")
            return False

    def get_solutions(self) -> List[sqlite3.Row]:
        """
        Get all solutions.

        Returns:
            List of solution rows
        """
        with self.conn:
            cursor = self.conn.execute('''
                SELECT s.*, p.bit_level, p.target_address
                FROM solutions s
                JOIN puzzles p ON s.puzzle_id = p.id
                ORDER BY s.verified_at DESC
            ''')
            return cursor.fetchall()

    def save_checkpoint(self, data: Dict[str, Any],
                       puzzle_id: Optional[int] = None,
                       worker_id: Optional[int] = None) -> bool:
        """
        Save a checkpoint.

        Args:
            data: Checkpoint data dictionary
            puzzle_id: Optional puzzle ID
            worker_id: Optional worker ID

        Returns:
            True if successful, False otherwise
        """
        try:
            with self.conn:
                self.conn.execute('''
                    INSERT INTO checkpoints (puzzle_id, worker_id, data, timestamp)
                    VALUES (?, ?, ?, ?)
                ''', (puzzle_id, worker_id, json.dumps(data), time.time()))
            logger.debug("Checkpoint saved")
            return True
        except Exception as e:
            logger.error(f"Error saving checkpoint: {e}")
            return False

    def load_checkpoint(self, puzzle_id: Optional[int] = None,
                       worker_id: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Load the latest checkpoint.

        Args:
            puzzle_id: Optional puzzle ID filter
            worker_id: Optional worker ID filter

        Returns:
            Checkpoint data dictionary or None
        """
        try:
            with self.conn:
                if puzzle_id is not None and worker_id is not None:
                    cursor = self.conn.execute('''
                        SELECT data FROM checkpoints
                        WHERE puzzle_id = ? AND worker_id = ?
                        ORDER BY timestamp DESC
                        LIMIT 1
                    ''', (puzzle_id, worker_id))
                elif puzzle_id is not None:
                    cursor = self.conn.execute('''
                        SELECT data FROM checkpoints
                        WHERE puzzle_id = ?
                        ORDER BY timestamp DESC
                        LIMIT 1
                    ''', (puzzle_id,))
                else:
                    cursor = self.conn.execute('''
                        SELECT data FROM checkpoints
                        ORDER BY timestamp DESC
                        LIMIT 1
                    ''')

                row = cursor.fetchone()
                if row:
                    return json.loads(row['data'])
                return None
        except Exception as e:
            logger.error(f"Error loading checkpoint: {e}")
            return None

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get database statistics.

        Returns:
            Dictionary with statistics
        """
        with self.conn:
            total_puzzles = self.conn.execute('SELECT COUNT(*) FROM puzzles').fetchone()[0]
            solved_puzzles = self.conn.execute(
                'SELECT COUNT(*) FROM puzzles WHERE status = "solved"'
            ).fetchone()[0]
            unsolved_puzzles = self.conn.execute(
                'SELECT COUNT(*) FROM puzzles WHERE status = "unsolved"'
            ).fetchone()[0]
            total_solutions = self.conn.execute('SELECT COUNT(*) FROM solutions').fetchone()[0]

            # Total keys checked
            cursor = self.conn.execute('SELECT SUM(keys_checked) FROM search_progress')
            total_keys = cursor.fetchone()[0] or 0

            return {
                'total_puzzles': total_puzzles,
                'solved_puzzles': solved_puzzles,
                'unsolved_puzzles': unsolved_puzzles,
                'total_solutions': total_solutions,
                'total_keys_checked': total_keys
            }

    def close(self) -> None:
        """Close the database connection."""
        if self.conn:
            self.conn.close()
            logger.info("Database connection closed")

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
