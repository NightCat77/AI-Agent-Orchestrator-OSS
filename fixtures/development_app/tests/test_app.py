import unittest

from app import add


class ExistingBehavior(unittest.TestCase):
    def test_integer_addition(self):
        self.assertEqual(add(2, 3), 5)

    def test_negative_addition(self):
        self.assertEqual(add(-2, 3), 1)

    def test_string_addition_remains_supported(self):
        self.assertEqual(add('backward ', 'compatible'), 'backward compatible')


if __name__ == '__main__':
    unittest.main()
