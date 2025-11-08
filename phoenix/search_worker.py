"""
Search Worker module for performing the actual puzzle solving.
Implements the core search algorithm, key generation, and address matching.
"""

import logging
import time
import threading
from typing import Optional, Dict, Any, Callable

from database import Database
from config import Config
import utils

logger = logging.getLogger(__name__)


class SearchWorker:
    """
    Core search engine for solving Bitcoin puzzles.
    Performs systematic private key search within specified ranges.
    """

    def __init__(self, worker_id: int, db: Database, config: Config, manager=None):
        """
        Initialize search worker.

        Args:
            worker_id: Unique worker identifier
            db: Database instance
            config: Configuration instance
            manager: Optional puzzle manager instance
        """
        self.worker_id = worker_id
        self.db = db
        self.config = config
        self.manager = manager

        self.current_puzzle = None
        self.keys_checked = 0
        self.session_keys_checked = 0
        self.last_checkpoint_time = time.time()
        self.last_checkpoint_keys = 0
        self.start_time = None
        self.running = False

        # Performance metrics
        self.performance_metrics = {
            'keys_per_second': 0,
            'total_time': 0,
            'checkpoints_saved': 0,
        }

        # Callbacks
        self.on_progress_callback: Optional[Callable] = None
        self.on_solution_callback: Optional[Callable] = None

        logger.info(f"Search Worker {worker_id} initialized")

    def set_progress_callback(self, callback: Callable) -> None:
        """Set callback for progress updates."""
        self.on_progress_callback = callback

    def set_solution_callback(self, callback: Callable) -> None:
        """Set callback for solution found."""
        self.on_solution_callback = callback

    def start(self) -> None:
        """Start the worker."""
        self.running = True
        self.start_time = time.time()
        logger.info(f"Worker {self.worker_id} started")

    def stop(self) -> None:
        """Stop the worker."""
        self.running = False
        logger.info(f"Worker {self.worker_id} stopped")

    def is_running(self) -> bool:
        """Check if worker is running."""
        return self.running

    def solve_puzzle(self, puzzle: Dict[str, Any],
                    start_key: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Solve a puzzle by searching through the key space.

        Args:
            puzzle: Puzzle dictionary with search parameters
            start_key: Optional starting key (for resuming)

        Returns:
            Solution dictionary if found, None otherwise
        """
        self.current_puzzle = puzzle
        self.session_keys_checked = 0

        puzzle_id = puzzle['id']
        bit_level = puzzle['bit_level']
        min_range = puzzle['min_range']
        max_range = puzzle['max_range']
        target_address = puzzle['target_address']

        # Determine starting point
        if start_key is not None:
            current_key = start_key
        else:
            # Check if there's saved progress
            progress = self.db.get_latest_progress(puzzle_id, self.worker_id)
            if progress:
                current_key = int(progress['last_key_checked']) + 1
                self.keys_checked = progress['keys_checked']
                logger.info(f"Resuming puzzle {puzzle_id} from key {current_key}")
            else:
                current_key = min_range

        logger.info(f"Worker {self.worker_id} solving puzzle {puzzle_id} "
                   f"(bit {bit_level}, range {min_range}-{max_range})")

        # Main search loop
        batch_size = self.config.get('search.batch_size', 1000)
        checkpoint_interval = self.config.get('search.checkpoint_interval', 30)
        checkpoint_keys = self.config.get('search.checkpoint_keys', 10000)

        try:
            while current_key <= max_range and self.running:
                # Search batch
                result = self._search_batch(
                    puzzle=puzzle,
                    start_key=current_key,
                    batch_size=batch_size
                )

                if result:
                    logger.info(f"Solution found by worker {self.worker_id}!")
                    return result

                current_key += batch_size

                # Check if checkpoint needed
                time_since_checkpoint = time.time() - self.last_checkpoint_time
                keys_since_checkpoint = self.session_keys_checked - self.last_checkpoint_keys

                if (time_since_checkpoint >= checkpoint_interval or
                    keys_since_checkpoint >= checkpoint_keys):
                    self._save_checkpoint(puzzle_id, current_key - 1)

                # Progress callback
                if self.on_progress_callback:
                    self.on_progress_callback(
                        worker_id=self.worker_id,
                        puzzle_id=puzzle_id,
                        keys_checked=self.session_keys_checked
                    )

        except KeyboardInterrupt:
            logger.info(f"Worker {self.worker_id} interrupted by user")
            self._save_checkpoint(puzzle_id, current_key - 1)
            raise

        except Exception as e:
            logger.error(f"Error in worker {self.worker_id}: {e}", exc_info=True)
            self._save_checkpoint(puzzle_id, current_key - 1)
            raise

        # No solution found in range
        logger.info(f"Worker {self.worker_id} completed puzzle {puzzle_id} search (no solution)")
        return None

    def _search_batch(self, puzzle: Dict[str, Any],
                     start_key: int, batch_size: int) -> Optional[Dict[str, Any]]:
        """
        Search a batch of private keys.

        Args:
            puzzle: Puzzle dictionary
            start_key: Starting private key
            batch_size: Number of keys to check

        Returns:
            Solution dictionary if found, None otherwise
        """
        bit_level = puzzle['bit_level']
        target_address = puzzle['target_address']
        max_range = puzzle['max_range']

        end_key = min(start_key + batch_size, max_range + 1)

        for private_key_dec in range(start_key, end_key):
            self.keys_checked += 1
            self.session_keys_checked += 1

            # Generate public key
            try:
                public_key = utils.private_key_to_public_key(private_key_dec, compressed=True)
            except Exception as e:
                logger.error(f"Error generating public key for {private_key_dec}: {e}")
                continue

            # Calculate hash160
            hash160 = utils.hash160(public_key)

            # Apply puzzle-specific transformations
            if bit_level == 46:
                # Apply XOR mask for puzzle 46
                mask_hex = self.config.get_bit_46_mask()
                hash160 = utils.apply_xor_mask(hash160, mask_hex)

            # Generate address
            address = utils.base58_check_encode(hash160, version=b'\x00')

            # Check if match
            if address == target_address:
                private_key_hex = utils.int_to_hex(private_key_dec)

                solution = {
                    'private_key_hex': private_key_hex,
                    'private_key_dec': private_key_dec,
                    'public_key': public_key.hex(),
                    'address': address,
                    'worker_id': self.worker_id,
                    'timestamp': time.time(),
                }

                # Solution callback
                if self.on_solution_callback:
                    self.on_solution_callback(
                        worker_id=self.worker_id,
                        puzzle_id=puzzle['id'],
                        solution=solution
                    )

                return solution

        return None

    def _save_checkpoint(self, puzzle_id: int, last_key_checked: int) -> None:
        """
        Save checkpoint of current progress.

        Args:
            puzzle_id: Current puzzle ID
            last_key_checked: Last key that was checked
        """
        try:
            self.db.save_progress(
                puzzle_id=puzzle_id,
                worker_id=self.worker_id,
                last_key_checked=last_key_checked,
                keys_checked=self.session_keys_checked
            )

            self.last_checkpoint_time = time.time()
            self.last_checkpoint_keys = self.session_keys_checked
            self.performance_metrics['checkpoints_saved'] += 1

            logger.debug(f"Worker {self.worker_id} checkpoint saved "
                        f"(puzzle {puzzle_id}, key {last_key_checked})")

        except Exception as e:
            logger.error(f"Error saving checkpoint: {e}")

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get worker statistics.

        Returns:
            Statistics dictionary
        """
        elapsed_time = time.time() - self.start_time if self.start_time else 0
        keys_per_second = self.keys_checked / elapsed_time if elapsed_time > 0 else 0

        return {
            'worker_id': self.worker_id,
            'running': self.running,
            'current_puzzle': self.current_puzzle['id'] if self.current_puzzle else None,
            'keys_checked': self.keys_checked,
            'session_keys_checked': self.session_keys_checked,
            'keys_per_second': keys_per_second,
            'elapsed_time': elapsed_time,
            'checkpoints_saved': self.performance_metrics['checkpoints_saved'],
        }

    def reset_statistics(self) -> None:
        """Reset worker statistics."""
        self.keys_checked = 0
        self.session_keys_checked = 0
        self.start_time = time.time()
        self.performance_metrics = {
            'keys_per_second': 0,
            'total_time': 0,
            'checkpoints_saved': 0,
        }

    def resume_from_checkpoint(self, checkpoint: Dict[str, Any]) -> None:
        """
        Resume from a saved checkpoint.

        Args:
            checkpoint: Checkpoint data dictionary
        """
        if 'keys_checked' in checkpoint:
            self.keys_checked = checkpoint['keys_checked']

        if 'last_checkpoint_time' in checkpoint:
            self.last_checkpoint_time = checkpoint['last_checkpoint_time']

        logger.info(f"Worker {self.worker_id} resumed from checkpoint "
                   f"(keys checked: {self.keys_checked})")

    def get_current_state(self) -> Dict[str, Any]:
        """
        Get current worker state for checkpointing.

        Returns:
            State dictionary
        """
        return {
            'worker_id': self.worker_id,
            'keys_checked': self.keys_checked,
            'session_keys_checked': self.session_keys_checked,
            'last_checkpoint_time': self.last_checkpoint_time,
            'current_puzzle': self.current_puzzle['id'] if self.current_puzzle else None,
            'timestamp': time.time(),
        }

    def benchmark(self, iterations: int = 10000) -> Dict[str, float]:
        """
        Benchmark worker performance.

        Args:
            iterations: Number of keys to test

        Returns:
            Benchmark results dictionary
        """
        logger.info(f"Worker {self.worker_id} starting benchmark ({iterations} iterations)")

        start_time = time.time()
        test_key = 1

        for i in range(iterations):
            public_key = utils.private_key_to_public_key(test_key + i, compressed=True)
            hash160 = utils.hash160(public_key)
            address = utils.base58_check_encode(hash160)

        elapsed = time.time() - start_time
        keys_per_second = iterations / elapsed

        results = {
            'iterations': iterations,
            'elapsed_time': elapsed,
            'keys_per_second': keys_per_second,
            'crypto_backend': utils.get_crypto_backend(),
        }

        logger.info(f"Benchmark results: {keys_per_second:.2f} keys/second")

        return results

    def cleanup(self) -> None:
        """Cleanup worker resources."""
        if self.current_puzzle:
            # Save final checkpoint
            self._save_checkpoint(
                self.current_puzzle['id'],
                self.keys_checked
            )

        self.stop()
        logger.info(f"Worker {self.worker_id} cleanup completed")

    def __repr__(self) -> str:
        """String representation."""
        return (f"SearchWorker(id={self.worker_id}, "
                f"running={self.running}, "
                f"keys_checked={self.keys_checked})")


class WorkerPool:
    """
    Manages a pool of search workers for parallel processing.
    """

    def __init__(self, db: Database, config: Config, manager=None):
        """
        Initialize worker pool.

        Args:
            db: Database instance
            config: Configuration instance
            manager: Optional puzzle manager instance
        """
        self.db = db
        self.config = config
        self.manager = manager
        self.workers: Dict[int, SearchWorker] = {}
        self.threads: Dict[int, threading.Thread] = {}
        self.running = False

        max_workers = config.get_max_workers()

        # Create workers
        for i in range(max_workers):
            worker = SearchWorker(
                worker_id=i,
                db=db,
                config=config,
                manager=manager
            )
            self.workers[i] = worker

        logger.info(f"Worker pool initialized with {max_workers} workers")

    def start_all(self) -> None:
        """Start all workers."""
        self.running = True

        for worker_id, worker in self.workers.items():
            worker.start()

        logger.info("All workers started")

    def stop_all(self) -> None:
        """Stop all workers."""
        self.running = False

        for worker_id, worker in self.workers.items():
            worker.stop()

        logger.info("All workers stopped")

    def get_worker(self, worker_id: int) -> Optional[SearchWorker]:
        """Get worker by ID."""
        return self.workers.get(worker_id)

    def get_all_statistics(self) -> Dict[int, Dict[str, Any]]:
        """
        Get statistics for all workers.

        Returns:
            Dictionary mapping worker ID to statistics
        """
        return {
            worker_id: worker.get_statistics()
            for worker_id, worker in self.workers.items()
        }

    def cleanup(self) -> None:
        """Cleanup all workers."""
        for worker in self.workers.values():
            worker.cleanup()

        logger.info("Worker pool cleanup completed")
