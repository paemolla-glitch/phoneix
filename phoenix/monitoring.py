"""
Monitoring dashboard module for real-time progress visualization.
Displays worker statistics, performance metrics, and solution tracking.
"""

import logging
import time
import threading
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class MonitoringDashboard:
    """
    Real-time CLI dashboard for monitoring puzzle solver progress.
    """

    def __init__(self, manager, config, workers=None):
        """
        Initialize monitoring dashboard.

        Args:
            manager: Puzzle manager instance
            config: Configuration instance
            workers: Optional list/dict of worker instances
        """
        self.manager = manager
        self.config = config
        self.workers = workers or {}
        self.running = False
        self.monitor_thread = None
        self.update_interval = config.get_monitoring_interval()

        # Display settings
        self.show_worker_stats = config.get('monitoring.show_worker_stats', True)
        self.show_performance = config.get('monitoring.show_performance_metrics', True)

        logger.info("Monitoring Dashboard initialized")

    def start(self) -> None:
        """Start the monitoring dashboard."""
        if self.running:
            logger.warning("Dashboard already running")
            return

        self.running = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()

        logger.info("Monitoring Dashboard started")

    def stop(self) -> None:
        """Stop the monitoring dashboard."""
        self.running = False

        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)

        logger.info("Monitoring Dashboard stopped")

    def _monitor_loop(self) -> None:
        """Main monitoring loop."""
        while self.running:
            try:
                self.display()
                time.sleep(self.update_interval)
            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f"Error in monitoring loop: {e}", exc_info=True)
                time.sleep(self.update_interval)

    def display(self) -> None:
        """Display current status."""
        # Clear screen (works on most terminals)
        print("\033[2J\033[H", end="")

        # Print header
        self._print_header()

        # Print overall statistics
        self._print_overall_stats()

        # Print puzzle status
        self._print_puzzle_status()

        # Print worker statistics
        if self.show_worker_stats:
            self._print_worker_stats()

        # Print performance metrics
        if self.show_performance:
            self._print_performance_metrics()

        # Print recent solutions
        self._print_recent_solutions()

        # Print footer
        self._print_footer()

    def _print_header(self) -> None:
        """Print dashboard header."""
        print("=" * 100)
        print(" " * 35 + "PHOENIX BITCOIN PUZZLE SOLVER")
        print(" " * 40 + f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 100)
        print()

    def _print_overall_stats(self) -> None:
        """Print overall statistics."""
        stats = self.manager.get_statistics()

        print("┌─ OVERALL STATISTICS " + "─" * 77 + "┐")
        print(f"│ Total Puzzles: {stats.get('total_puzzles', 0):<15} "
              f"Solved: {stats.get('solved_puzzles', 0):<15} "
              f"Unsolved: {stats.get('unsolved_puzzles', 0):<15} │")

        total_keys = stats.get('total_keys_checked', 0)
        keys_str = self._format_large_number(total_keys)

        kps = stats.get('keys_per_second', 0)
        kps_str = self._format_number(kps, decimals=2)

        print(f"│ Total Keys Checked: {keys_str:<30} "
              f"Keys/Second: {kps_str:<25} │")

        # Estimate time running
        start_time = stats.get('start_time')
        if start_time:
            elapsed = time.time() - start_time
            elapsed_str = self._format_time(elapsed)
            print(f"│ Time Running: {elapsed_str:<83} │")

        print("└" + "─" * 98 + "┘")
        print()

    def _print_puzzle_status(self) -> None:
        """Print current puzzle status."""
        # Get active puzzles from workers
        active_puzzles = {}

        if isinstance(self.workers, dict):
            for worker_id, worker in self.workers.items():
                if hasattr(worker, 'current_puzzle') and worker.current_puzzle:
                    puzzle_id = worker.current_puzzle['id']
                    if puzzle_id not in active_puzzles:
                        active_puzzles[puzzle_id] = worker.current_puzzle

        if not active_puzzles:
            return

        print("┌─ ACTIVE PUZZLES " + "─" * 81 + "┐")

        for puzzle_id, puzzle in list(active_puzzles.items())[:5]:  # Show max 5
            bit_level = puzzle.get('bit_level', '?')
            target_addr = puzzle.get('target_address', 'N/A')
            min_range = puzzle.get('min_range', 0)
            max_range = puzzle.get('max_range', 0)

            # Calculate approximate progress
            # This is simplified - real progress tracking would be more complex
            range_size = max_range - min_range if max_range > min_range else 1

            print(f"│ Puzzle #{puzzle_id} (Bit {bit_level}): {target_addr:<50} │")

        print("└" + "─" * 98 + "┘")
        print()

    def _print_worker_stats(self) -> None:
        """Print worker statistics."""
        if not self.workers:
            return

        print("┌─ WORKER STATISTICS " + "─" * 77 + "┐")
        print(f"│ {'ID':<4} {'Status':<12} {'Puzzle':<8} {'Keys Checked':<18} "
              f"{'Keys/Sec':<15} {'Uptime':<15} │")
        print("├" + "─" * 98 + "┤")

        workers_list = []
        if isinstance(self.workers, dict):
            workers_list = list(self.workers.items())
        elif isinstance(self.workers, list):
            workers_list = [(i, w) for i, w in enumerate(self.workers)]

        for worker_id, worker in workers_list[:10]:  # Show max 10 workers
            if hasattr(worker, 'get_statistics'):
                worker_stats = worker.get_statistics()

                status = "Running" if worker_stats.get('running') else "Idle"
                puzzle_id = worker_stats.get('current_puzzle', '-')
                keys_checked = self._format_large_number(worker_stats.get('keys_checked', 0))
                kps = self._format_number(worker_stats.get('keys_per_second', 0), decimals=2)
                uptime = self._format_time(worker_stats.get('elapsed_time', 0))

                print(f"│ {worker_id:<4} {status:<12} {str(puzzle_id):<8} {keys_checked:<18} "
                      f"{kps:<15} {uptime:<15} │")

        print("└" + "─" * 98 + "┘")
        print()

    def _print_performance_metrics(self) -> None:
        """Print performance metrics."""
        stats = self.manager.get_statistics()

        print("┌─ PERFORMANCE METRICS " + "─" * 75 + "┐")

        # Calculate metrics
        total_keys = stats.get('total_keys_checked', 0)
        start_time = stats.get('start_time')

        if start_time and start_time > 0:
            elapsed = time.time() - start_time

            if elapsed > 0:
                avg_kps = total_keys / elapsed
                current_kps = stats.get('keys_per_second', 0)

                print(f"│ Current Rate: {self._format_number(current_kps, 2):<20} keys/second   "
                      f"Average Rate: {self._format_number(avg_kps, 2):<20} keys/second │")

                # Estimate completion time (very rough estimate)
                # This would need more sophisticated logic in production
                if current_kps > 0:
                    # Just show rate info for now
                    pass

        # Worker efficiency
        active_workers = stats.get('active_workers', 0)
        if active_workers > 0:
            print(f"│ Active Workers: {active_workers:<83} │")

        print("└" + "─" * 98 + "┘")
        print()

    def _print_recent_solutions(self) -> None:
        """Print recently found solutions."""
        try:
            solutions = self.manager.db.get_solutions()

            if not solutions:
                return

            print("┌─ RECENT SOLUTIONS " + "─" * 79 + "┐")
            print(f"│ {'Puzzle':<8} {'Bit':<5} {'Private Key (Hex)':<40} {'Verified':<20} │")
            print("├" + "─" * 98 + "┤")

            # Show last 5 solutions
            for solution in solutions[:5]:
                puzzle_id = solution['puzzle_id']
                bit_level = solution.get('bit_level', '?')
                private_key = solution['private_key_hex'][:38] + ".."
                verified_time = datetime.fromtimestamp(solution['verified_at']).strftime('%Y-%m-%d %H:%M:%S')

                print(f"│ {puzzle_id:<8} {bit_level:<5} {private_key:<40} {verified_time:<20} │")

            print("└" + "─" * 98 + "┘")
            print()

        except Exception as e:
            logger.error(f"Error displaying solutions: {e}")

    def _print_footer(self) -> None:
        """Print dashboard footer."""
        print("=" * 100)
        print(" " * 30 + "Press Ctrl+C to stop the solver")
        print("=" * 100)

    def _format_large_number(self, num: int) -> str:
        """
        Format large numbers with appropriate suffixes (K, M, B, T).

        Args:
            num: Number to format

        Returns:
            Formatted string
        """
        if num < 1000:
            return str(num)
        elif num < 1_000_000:
            return f"{num / 1_000:.2f}K"
        elif num < 1_000_000_000:
            return f"{num / 1_000_000:.2f}M"
        elif num < 1_000_000_000_000:
            return f"{num / 1_000_000_000:.2f}B"
        else:
            return f"{num / 1_000_000_000_000:.2f}T"

    def _format_number(self, num: float, decimals: int = 0) -> str:
        """
        Format a number with thousands separators.

        Args:
            num: Number to format
            decimals: Number of decimal places

        Returns:
            Formatted string
        """
        if decimals > 0:
            return f"{num:,.{decimals}f}"
        else:
            return f"{int(num):,}"

    def _format_time(self, seconds: float) -> str:
        """
        Format time duration in human-readable format.

        Args:
            seconds: Duration in seconds

        Returns:
            Formatted time string
        """
        if seconds < 60:
            return f"{int(seconds)}s"
        elif seconds < 3600:
            minutes = int(seconds / 60)
            secs = int(seconds % 60)
            return f"{minutes}m {secs}s"
        elif seconds < 86400:
            hours = int(seconds / 3600)
            minutes = int((seconds % 3600) / 60)
            return f"{hours}h {minutes}m"
        else:
            days = int(seconds / 86400)
            hours = int((seconds % 86400) / 3600)
            return f"{days}d {hours}h"

    def print_summary(self) -> None:
        """Print a summary report."""
        stats = self.manager.get_statistics()

        print("\n" + "=" * 100)
        print(" " * 40 + "SUMMARY REPORT")
        print("=" * 100)

        print(f"\nTotal Puzzles: {stats.get('total_puzzles', 0)}")
        print(f"Solved Puzzles: {stats.get('solved_puzzles', 0)}")
        print(f"Unsolved Puzzles: {stats.get('unsolved_puzzles', 0)}")
        print(f"\nTotal Keys Checked: {self._format_large_number(stats.get('total_keys_checked', 0))}")
        print(f"Solutions Found: {stats.get('solutions_found', 0)}")

        start_time = stats.get('start_time')
        if start_time:
            elapsed = time.time() - start_time
            print(f"Total Time: {self._format_time(elapsed)}")

            if elapsed > 0:
                avg_kps = stats.get('total_keys_checked', 0) / elapsed
                print(f"Average Rate: {self._format_number(avg_kps, 2)} keys/second")

        print("=" * 100)


class SimpleProgressBar:
    """Simple progress bar for console output."""

    def __init__(self, total: int, width: int = 50, prefix: str = ''):
        """
        Initialize progress bar.

        Args:
            total: Total number of items
            width: Width of progress bar in characters
            prefix: Prefix text
        """
        self.total = total
        self.width = width
        self.prefix = prefix
        self.current = 0
        self.start_time = time.time()

    def update(self, current: int) -> None:
        """
        Update progress bar.

        Args:
            current: Current progress value
        """
        self.current = current
        self.display()

    def display(self) -> None:
        """Display the progress bar."""
        if self.total == 0:
            percent = 0
        else:
            percent = (self.current / self.total) * 100

        filled = int(self.width * self.current // self.total) if self.total > 0 else 0
        bar = '█' * filled + '-' * (self.width - filled)

        elapsed = time.time() - self.start_time
        rate = self.current / elapsed if elapsed > 0 else 0

        print(f'\r{self.prefix}|{bar}| {percent:.1f}% ({self.current}/{self.total}) '
              f'[{rate:.2f} keys/s]', end='', flush=True)

    def finish(self) -> None:
        """Finish the progress bar."""
        print()


def print_banner() -> None:
    """Print application banner."""
    banner = """
    ╔═══════════════════════════════════════════════════════════════════════════════╗
    ║                                                                               ║
    ║                     ██████╗ ██╗  ██╗ ██████╗ ███████╗███╗   ██╗██╗██╗  ██╗  ║
    ║                     ██╔══██╗██║  ██║██╔═══██╗██╔════╝████╗  ██║██║╚██╗██╔╝  ║
    ║                     ██████╔╝███████║██║   ██║█████╗  ██╔██╗ ██║██║ ╚███╔╝   ║
    ║                     ██╔═══╝ ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║██║ ██╔██╗   ║
    ║                     ██║     ██║  ██║╚██████╔╝███████╗██║ ╚████║██║██╔╝ ██╗  ║
    ║                     ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝  ║
    ║                                                                               ║
    ║                          Bitcoin Puzzle Solver v1.0                           ║
    ║                                                                               ║
    ╚═══════════════════════════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_startup_info(config: Any, db: Any) -> None:
    """
    Print startup information.

    Args:
        config: Configuration instance
        db: Database instance
    """
    print("\n┌─ CONFIGURATION " + "─" * 82 + "┐")
    print(f"│ Database: {config.get_database_path():<83} │")
    print(f"│ Max Workers: {config.get_max_workers():<81} │")
    print(f"│ Checkpoint Interval: {config.get_checkpoint_interval()}s{' ' * 68} │")
    print(f"│ GPU Acceleration: {'Enabled' if config.is_gpu_enabled() else 'Disabled':<78} │")
    print("└" + "─" * 98 + "┘")

    stats = db.get_statistics()
    print("\n┌─ DATABASE STATUS " + "─" * 80 + "┐")
    print(f"│ Total Puzzles: {stats.get('total_puzzles', 0):<81} │")
    print(f"│ Unsolved Puzzles: {stats.get('unsolved_puzzles', 0):<78} │")
    print(f"│ Solved Puzzles: {stats.get('solved_puzzles', 0):<80} │")
    print("└" + "─" * 98 + "┘\n")
