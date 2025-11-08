"""
Puzzle Manager module for orchestrating the Bitcoin puzzle solving process.
Manages puzzle assignments, worker coordination, solution verification, and progress tracking.
"""

import logging
import time
import threading
from typing import Optional, Dict, List, Any
from queue import Queue, Empty

from database import Database
from config import Config
from verification import verify_solution

logger = logging.getLogger(__name__)


class PuzzleManager:
    """
    Master orchestrator for the puzzle solving system.
    Coordinates workers, manages puzzle distribution, and handles solutions.
    """

    def __init__(self, db: Database, config: Config):
        """
        Initialize the puzzle manager.

        Args:
            db: Database instance
            config: Configuration instance
        """
        self.db = db
        self.config = config
        self.active_workers = {}
        self.solution_queue = Queue()
        self.progress_queue = Queue()
        self.running = False
        self.stats = {
            'total_keys_checked': 0,
            'keys_per_second': 0,
            'start_time': None,
            'solutions_found': 0,
            'puzzles_solved': 0,
        }
        self.lock = threading.Lock()

        logger.info("Puzzle Manager initialized")

    def start(self) -> None:
        """Start the puzzle manager."""
        with self.lock:
            if self.running:
                logger.warning("Puzzle Manager already running")
                return

            self.running = True
            self.stats['start_time'] = time.time()

        logger.info("Puzzle Manager started")

    def stop(self) -> None:
        """Stop the puzzle manager."""
        with self.lock:
            if not self.running:
                return

            self.running = False

        logger.info("Puzzle Manager stopped")

    def is_running(self) -> bool:
        """Check if puzzle manager is running."""
        with self.lock:
            return self.running

    def register_worker(self, worker_id: int, worker_info: Dict[str, Any]) -> None:
        """
        Register a worker with the manager.

        Args:
            worker_id: Unique worker identifier
            worker_info: Worker information dictionary
        """
        with self.lock:
            self.active_workers[worker_id] = {
                'info': worker_info,
                'status': 'idle',
                'current_puzzle': None,
                'keys_checked': 0,
                'last_update': time.time(),
            }

        logger.info(f"Worker {worker_id} registered")

    def unregister_worker(self, worker_id: int) -> None:
        """
        Unregister a worker.

        Args:
            worker_id: Worker identifier
        """
        with self.lock:
            if worker_id in self.active_workers:
                del self.active_workers[worker_id]
                logger.info(f"Worker {worker_id} unregistered")

    def get_next_puzzle_assignment(self, worker_id: int) -> Optional[Dict[str, Any]]:
        """
        Get the next puzzle for a worker to solve.

        Args:
            worker_id: Worker requesting assignment

        Returns:
            Puzzle assignment dictionary or None if no puzzles available
        """
        # Get next unsolved puzzle from database
        puzzle_row = self.db.get_next_puzzle()

        if not puzzle_row:
            logger.info("No unsolved puzzles available")
            return None

        # Convert row to dictionary
        puzzle = {
            'id': puzzle_row['id'],
            'bit_level': puzzle_row['bit_level'],
            'min_range': int(puzzle_row['min_range']),
            'max_range': int(puzzle_row['max_range']),
            'target_address': puzzle_row['target_address'],
            'hash160': puzzle_row['hash160'],
            'status': puzzle_row['status'],
        }

        # Update worker status
        with self.lock:
            if worker_id in self.active_workers:
                self.active_workers[worker_id]['status'] = 'working'
                self.active_workers[worker_id]['current_puzzle'] = puzzle['id']
                self.active_workers[worker_id]['last_update'] = time.time()

        # Update puzzle status in database
        self.db.update_puzzle_status(puzzle['id'], 'solving')

        logger.info(f"Assigned puzzle {puzzle['id']} (bit {puzzle['bit_level']}) to worker {worker_id}")

        return puzzle

    def submit_solution(self, worker_id: int, puzzle_id: int, solution: Dict[str, Any]) -> bool:
        """
        Submit a found solution for verification and storage.

        Args:
            worker_id: Worker that found the solution
            puzzle_id: Puzzle ID
            solution: Solution dictionary

        Returns:
            True if solution is valid and saved, False otherwise
        """
        logger.info(f"Worker {worker_id} submitted solution for puzzle {puzzle_id}")

        # Get puzzle from database
        puzzle_row = self.db.get_puzzle_by_id(puzzle_id)
        if not puzzle_row:
            logger.error(f"Puzzle {puzzle_id} not found in database")
            return False

        puzzle = {
            'id': puzzle_row['id'],
            'bit_level': puzzle_row['bit_level'],
            'target_address': puzzle_row['target_address'],
            'hash160': puzzle_row['hash160'],
        }

        # Verify solution
        if self.config.get('puzzle.verify_solutions', True):
            if not verify_solution(puzzle, solution):
                logger.error(f"Solution verification failed for puzzle {puzzle_id}")
                return False

            logger.info(f"Solution verified for puzzle {puzzle_id}")

        # Save solution to database
        success = self.db.save_solution(
            puzzle_id=puzzle_id,
            private_key_hex=solution['private_key_hex'],
            private_key_dec=solution['private_key_dec'],
            public_key=solution['public_key'],
            address=solution['address']
        )

        if success:
            with self.lock:
                self.stats['solutions_found'] += 1
                self.stats['puzzles_solved'] += 1

            logger.info(f"Solution saved for puzzle {puzzle_id}: {solution['private_key_hex']}")
            self._log_solution(puzzle, solution)

        return success

    def update_progress(self, worker_id: int, puzzle_id: int,
                       last_key_checked: int, keys_checked: int) -> None:
        """
        Update progress for a worker.

        Args:
            worker_id: Worker identifier
            puzzle_id: Current puzzle ID
            last_key_checked: Last private key checked
            keys_checked: Number of keys checked
        """
        # Update worker status
        with self.lock:
            if worker_id in self.active_workers:
                self.active_workers[worker_id]['keys_checked'] = keys_checked
                self.active_workers[worker_id]['last_update'] = time.time()

            # Update global stats
            self.stats['total_keys_checked'] += keys_checked

            # Calculate keys per second
            elapsed = time.time() - self.stats['start_time']
            if elapsed > 0:
                self.stats['keys_per_second'] = self.stats['total_keys_checked'] / elapsed

        # Save progress to database
        self.db.save_progress(puzzle_id, worker_id, last_key_checked, keys_checked)

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get current statistics.

        Returns:
            Statistics dictionary
        """
        with self.lock:
            stats = self.stats.copy()

            # Add database statistics
            db_stats = self.db.get_statistics()
            stats.update(db_stats)

            # Add worker statistics
            stats['active_workers'] = len(self.active_workers)
            stats['workers'] = {}

            for worker_id, worker_data in self.active_workers.items():
                stats['workers'][worker_id] = {
                    'status': worker_data['status'],
                    'current_puzzle': worker_data['current_puzzle'],
                    'keys_checked': worker_data['keys_checked'],
                    'last_update': worker_data['last_update'],
                }

        return stats

    def get_worker_status(self, worker_id: int) -> Optional[Dict[str, Any]]:
        """
        Get status of a specific worker.

        Args:
            worker_id: Worker identifier

        Returns:
            Worker status dictionary or None
        """
        with self.lock:
            if worker_id in self.active_workers:
                return self.active_workers[worker_id].copy()
        return None

    def load_puzzles_from_csv(self, csv_path: str) -> int:
        """
        Load puzzles from CSV file into database.

        Args:
            csv_path: Path to CSV file

        Returns:
            Number of puzzles loaded
        """
        import csv

        count = 0

        try:
            with open(csv_path, 'r') as f:
                reader = csv.DictReader(f)

                for row in reader:
                    puzzle_id = int(row.get('id', row.get('puzzle_id', 0)))
                    bit_level = int(row.get('bit_level', row.get('bits', 0)))

                    # Parse range
                    min_range_str = row.get('min_range', row.get('start_range', '0'))
                    max_range_str = row.get('max_range', row.get('end_range', '0'))

                    # Handle scientific notation and hex
                    if 'e+' in min_range_str.lower():
                        min_range = int(float(min_range_str))
                    elif min_range_str.startswith('0x'):
                        min_range = int(min_range_str, 16)
                    else:
                        min_range = int(min_range_str)

                    if 'e+' in max_range_str.lower():
                        max_range = int(float(max_range_str))
                    elif max_range_str.startswith('0x'):
                        max_range = int(max_range_str, 16)
                    else:
                        max_range = int(max_range_str)

                    target_address = row.get('target_address', row.get('address', ''))
                    hash160 = row.get('hash160', None)

                    if puzzle_id and bit_level and target_address:
                        self.db.add_puzzle(
                            puzzle_id=puzzle_id,
                            bit_level=bit_level,
                            min_range=min_range,
                            max_range=max_range,
                            target_address=target_address,
                            hash160=hash160
                        )
                        count += 1

            logger.info(f"Loaded {count} puzzles from {csv_path}")

        except Exception as e:
            logger.error(f"Error loading puzzles from CSV: {e}")

        return count

    def save_checkpoint(self) -> bool:
        """
        Save current state checkpoint.

        Returns:
            True if successful
        """
        try:
            checkpoint_data = {
                'timestamp': time.time(),
                'stats': self.stats.copy(),
                'active_workers': {},
            }

            # Save worker states
            with self.lock:
                for worker_id, worker_data in self.active_workers.items():
                    checkpoint_data['active_workers'][worker_id] = {
                        'status': worker_data['status'],
                        'current_puzzle': worker_data['current_puzzle'],
                        'keys_checked': worker_data['keys_checked'],
                    }

            return self.db.save_checkpoint(checkpoint_data)

        except Exception as e:
            logger.error(f"Error saving checkpoint: {e}")
            return False

    def load_checkpoint(self) -> bool:
        """
        Load state from checkpoint.

        Returns:
            True if successful
        """
        try:
            checkpoint_data = self.db.load_checkpoint()

            if not checkpoint_data:
                logger.info("No checkpoint found")
                return False

            # Restore stats
            if 'stats' in checkpoint_data:
                with self.lock:
                    self.stats.update(checkpoint_data['stats'])
                    # Reset start time
                    self.stats['start_time'] = time.time()

            logger.info(f"Checkpoint loaded from {checkpoint_data.get('timestamp', 'unknown')}")
            return True

        except Exception as e:
            logger.error(f"Error loading checkpoint: {e}")
            return False

    def _log_solution(self, puzzle: Dict[str, Any], solution: Dict[str, Any]) -> None:
        """
        Log solution details to file and console.

        Args:
            puzzle: Puzzle dictionary
            solution: Solution dictionary
        """
        log_message = f"""
{'='*80}
SOLUTION FOUND!
{'='*80}
Puzzle ID: {puzzle['id']}
Bit Level: {puzzle['bit_level']}
Target Address: {puzzle['target_address']}
{'='*80}
Private Key (Hex): {solution['private_key_hex']}
Private Key (Dec): {solution['private_key_dec']}
Public Key: {solution['public_key']}
Address: {solution['address']}
{'='*80}
        """

        logger.info(log_message)

        # Also write to solutions file
        try:
            with open('solutions.txt', 'a') as f:
                f.write(log_message + '\n')
        except Exception as e:
            logger.error(f"Error writing solution to file: {e}")

    def cleanup(self) -> None:
        """Cleanup resources."""
        self.stop()
        logger.info("Puzzle Manager cleanup completed")

    def __enter__(self):
        """Context manager entry."""
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.cleanup()
