/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.hadoop.hive.metastore.tools.mcp;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * A regular expression that a client of a tool sends. The engine of Java cannot be interrupted and
 * runs some expressions for hours on one name, so an expression is compiled only when the readings
 * of the name bound its cost: the parts that run long without reading the name are refused here,
 * and the others are matched through {@link CountedName}.
 */
final class CheckedExpression {
  private CheckedExpression() {
  }

  /** Compiles the expression for matching without regard to case, or says why it is refused. */
  static Pattern compile(String argument, String expression) {
    for (int i = 0; i < expression.length(); i++) {
      if (expression.charAt(i) < 0x20) {
        // The reading below takes the character of code zero for the end of the expression
        throw new IllegalArgumentException("Argument '" + argument + "' contains a control character: write it "
            + "without line breaks and tabs");
      }
    }
    if (enablesComments(expression)) {
      // With the flag on, spaces and comments between a group and its repetition hide it from the reading below
      throw new IllegalArgumentException("Argument '" + argument + "' turns the COMMENTS flag on: write it without "
          + "spaces and comments between its parts");
    }
    boolean whole;
    try {
      whole = new Reader(expression).read();
    } catch (Hazard e) {
      throw new IllegalArgumentException(e.repetition
          ? "Argument '" + argument + "' repeats a part that can match no characters 2 or more times: write it out "
              + "instead"
          : "Argument '" + argument + "' can match no characters in more than one way: write it out instead");
    }
    try {
      Pattern pattern = Pattern.compile(expression, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
      if (!whole) {
        // The reading stopped before the end, so what it found is worth nothing
        throw new IllegalArgumentException(
            "Argument '" + argument + "' could not be read to its end: write it simpler");
      }
      return pattern;
    } catch (PatternSyntaxException e) {
      throw new IllegalArgumentException(
          "Argument '" + argument + "' is not a valid regular expression: " + MetadataTools.firstLine(e.getMessage()));
    }
  }

  /** Finds the expression in the name; the readings of the name are counted. */
  static boolean find(Pattern expression, String name) {
    return expression.matcher(new CountedName(name)).find();
  }

  /** Matches the expression against the whole name; the readings of the name are counted. */
  static boolean whole(Pattern expression, String name) {
    return expression.matcher(new CountedName(name)).matches();
  }

  /** Whether the expression turns the COMMENTS flag on with an inline modifier, as in {@code (?x)} or {@code (?ix:}. */
  private static boolean enablesComments(String expression) {
    for (int i = expression.indexOf("(?"); i >= 0; i = expression.indexOf("(?", i + 1)) {
      // The flag letters before the minus are the ones the modifier turns on
      int j = i + 2;
      while (j < expression.length() && Character.isLetter(expression.charAt(j))) {
        j++;
      }
      int minus = expression.indexOf('-', i + 2);
      boolean enabled = minus < 0 || minus >= j;
      if (enabled && expression.substring(i + 2, j).contains("x")) {
        return true;
      }
    }
    return false;
  }

  /** Why an expression is refused before it is compiled. */
  private static final class Hazard extends RuntimeException {
    private final boolean repetition;

    private Hazard(boolean repetition) {
      super(null, null, false, false);
      this.repetition = repetition;
    }
  }

  /**
   * Reads the expression part by part and stops with a {@link Hazard} at the first part that
   * repeats, 2 or more times, a part that can match no character, or that can match no character
   * in more than one way. Both run long without reading the name: the engine iterates the first,
   * and every optional of the second kind doubles the ways along a row of them. What the reading
   * of a part says of it: in how many ways it matches no character without reading the name, 0
   * when it has none, and whether it can match no character at all, which a backreference to its
   * group makes use of.
   */
  private static final class Reader {
    /** What the reading of a part says of it; whether it is a group sets a star over it apart. */
    private record Part(int ways, boolean empty, boolean group) {
      private Part(int ways, boolean empty) {
        this(ways, empty, false);
      }
    }

    /** An anchor, an empty group: one way to match no character. */
    private static final Part NOTHING = new Part(1, true);
    /** A character, a class: nothing to match with. */
    private static final Part CHARACTER = new Part(0, false);
    /** A word bound: it reads a character of the name at every position of a name that has one. */
    private static final Part BOUND = new Part(0, true);

    private final String expression;
    private int at;
    /** What the reading of every capturing group said of it by its number, null until the group is read to its end. */
    private final List<Part> groups = new ArrayList<>();
    private final Map<String, Part> names = new HashMap<>();

    private Reader(String expression) {
      this.expression = expression;
    }

    /** Whether the whole expression was read. */
    private boolean read() {
      alternatives();
      return at == expression.length();
    }

    private char peek() {
      return peek(0);
    }

    private char peek(int ahead) {
      return at + ahead < expression.length() ? expression.charAt(at + ahead) : '\0';
    }

    private static void oneWayAtMost(int ways) {
      if (ways > 1) {
        throw new Hazard(false);
      }
    }

    /** The alternatives separated by |; their ways add up. */
    private Part alternatives() {
      Part part = sequence();
      int ways = part.ways();
      boolean empty = part.empty();
      while (peek() == '|') {
        at++;
        part = sequence();
        ways += part.ways();
        empty |= part.empty();
      }
      oneWayAtMost(ways);
      return new Part(ways, empty);
    }

    /** The parts one after another; their ways multiply. */
    private Part sequence() {
      int ways = 1;
      boolean empty = true;
      while (peek() != '\0' && peek() != '|' && peek() != ')') {
        Part part = repetition(atom());
        if (part.ways() == 0 || ways == 0) {
          ways = 0;
        } else {
          ways = part.ways();
        }
        empty &= part.empty();
      }
      return new Part(ways, empty);
    }

    /** What repeats the part before it, and what the two are together. */
    private Part repetition(Part part) {
      int ways = part.ways();
      boolean empty = part.empty();
      boolean group = part.group();
      while (true) {
        char c = peek();
        if (c != '*' && c != '+' && c != '?' && c != '{') {
          return new Part(ways, empty);
        }
        int[] bounds = bounds();
        if (bounds == null) {
          return new Part(ways, empty);
        }
        if (peek() == '?' || peek() == '+') {
          // The repetition is reluctant or possessive
          at++;
        }
        if (bounds[0] >= 2 && ways > 0) {
          throw new Hazard(true);
        }
        if (bounds[0] > 0) {
          return new Part(ways, empty);
        }
        // The engine leaves an optional that matches nothing where it is, and has the way around it too.
        // It runs a star over a group that can match nothing once with the group matching nothing, and
        // then again without the group
        ways = bounds[1] == 1 ? ways + 1 : group && ways > 0 ? 2 : 1;
        oneWayAtMost(ways);
        empty = true;
      }
    }

    /**
     * The lower and the upper bound of the repetition at the cursor, * + ? or {n} {n,} {n,m}, which
     * it steps over; null when the brace is a character and no repetition.
     */
    private int[] bounds() {
      char c = expression.charAt(at);
      if (c != '{') {
        at++;
        return c == '*' ? new int[] {0, Integer.MAX_VALUE}
            : c == '+' ? new int[] {1, Integer.MAX_VALUE} : new int[] {0, 1};
      }
      int end = at + 1;
      while (Character.isDigit(character(end))) {
        end++;
      }
      if (end == at + 1 || (character(end) != '}' && character(end) != ',')) {
        return null;
      }
      int least = number(expression.substring(at + 1, end));
      int most;
      if (character(end) == '}') {
        most = least;
      } else {
        end++;
        int start = end;
        while (Character.isDigit(character(end))) {
          end++;
        }
        most = end == start ? Integer.MAX_VALUE : number(expression.substring(start, end));
        if (character(end) != '}') {
          return null;
        }
      }
      at = end + 1;
      return new int[] {least, most};
    }

    private char character(int index) {
      return index < expression.length() ? expression.charAt(index) : '\0';
    }

    private static int number(String digits) {
      return digits.length() > 9 ? Integer.MAX_VALUE : Integer.parseInt(digits);
    }

    /** One thing that can be repeated: a character, a class, a group, an assertion, a backreference. */
    private Part atom() {
      char c = expression.charAt(at++);
      switch (c) {
      case '(':
        return group();
      case '[':
        // A closing bracket first in the class is a character of it
        if (peek() == '^') {
          at++;
        }
        if (peek() == ']') {
          at++;
        }
        while (at < expression.length() && peek() != ']') {
          at += peek() == '\\' ? 2 : 1;
        }
        at++;
        return CHARACTER;
      case '\\':
        return escaped();
      case '^':
      case '$':
        return NOTHING;
      default:
        return CHARACTER;
      }
    }

    private Part group() {
      boolean capturing = true;
      boolean lookAround = false;
      boolean negative = false;
      String name = null;
      if (peek() == '?') {
        capturing = false;
        at++;
        char c = peek();
        if (c == '=' || c == '!') {
          lookAround = true;
          negative = c == '!';
          at++;
        } else if (c == '<' && (peek(1) == '=' || peek(1) == '!')) {
          lookAround = true;
          negative = peek(1) == '!';
          at += 2;
        } else if (c == '<') {
          capturing = true;
          int end = expression.indexOf('>', at + 1);
          name = expression.substring(at + 1, end < 0 ? expression.length() : end);
          at = end < 0 ? expression.length() : end + 1;
        } else {
          // Flags for the rest of the expression, or for the group after the colon
          while (Character.isLetter(peek()) || peek() == '-') {
            at++;
          }
          if (peek() == ')') {
            at++;
            return NOTHING;
          }
          // The colon, or the bracket of an atomic group, whose content is read like any other
          at++;
        }
      }
      int slot = -1;
      if (capturing) {
        slot = groups.size();
        groups.add(null);
      }
      Part body = alternatives();
      if (peek() == ')') {
        at++;
      }
      if (capturing) {
        groups.set(slot, body);
      }
      if (name != null) {
        names.put(name, body);
      }
      // A lookaround matches no character wherever it stands. A negative one holds too where its body fails
      // without reading the name, as at the end of it; a positive one only where its body matched nothing
      // without reading
      return lookAround ? new Part(negative || body.ways() > 0 ? Math.max(1, body.ways()) : 0, true, true)
          : new Part(body.ways(), body.empty(), true);
    }

    private Part escaped() {
      char c = peek();
      at++;
      if (Character.isDigit(c)) {
        return backreference();
      }
      if (c == 'k' && peek() == '<') {
        int end = expression.indexOf('>', at + 1);
        if (end < 0) {
          return unread();
        }
        Part group = names.get(expression.substring(at + 1, end));
        at = end + 1;
        return group == null ? NOTHING : ofGroup(group);
      }
      if (c == 'Q') {
        int end = expression.indexOf("\\E", at);
        boolean empty = end == at;
        at = end < 0 ? expression.length() : end + 2;
        return empty ? NOTHING : CHARACTER;
      }
      if ((c == 'p' || c == 'P') && peek() == '{') {
        int end = expression.indexOf('}', at);
        if (end < 0) {
          return unread();
        }
        at = end + 1;
      }
      // \b reads a character of the name at every position of a name that has one, and fails on an empty name;
      // \B holds on an empty name without reading, so it counts like \A \z \Z and \G, which compare the
      // position alone
      if ("AZZzGB".indexOf(c) >= 0) {
        return NOTHING;
      }
      return c == 'b' ? BOUND : CHARACTER;
    }

    /** What is left of an expression that cannot be read to its end is left to the engine to refuse. */
    private Part unread() {
      at = expression.length();
      return CHARACTER;
    }

    /**
     * The backreference of the digits. It matches what its group captured, so it matches nothing
     * without reading wherever the group can match nothing, an assertion in its body included.
     */
    private Part backreference() {
      int start = at - 1;
      while (Character.isDigit(peek())) {
        at++;
      }
      String digits = expression.substring(start, at);
      // \0 begins an octal escape, a character
      if (digits.startsWith("0")) {
        return CHARACTER;
      }
      // A group that is not closed yet, or a number too long to be one, is taken as able to match nothing
      boolean known = digits.length() <= 6;
      int number = known ? Integer.parseInt(digits) : 0;
      if (number >= 1 && number <= groups.size() && groups.get(number - 1) != null) {
        return ofGroup(groups.get(number - 1));
      }
      return NOTHING;
    }

    /** The backreference to a group that can match nothing is one way to match nothing at least. */
    private static Part ofGroup(Part group) {
      return group.empty() ? new Part(Math.max(1, group.ways()), true) : group;
    }
  }

  /**
   * A name as the engine reads it. The readings are counted, and an expression that backtracks
   * without end is cut off: Java cannot interrupt it in any other way.
   */
  static final class CountedName implements CharSequence {
    // A common expression like .*_id$ reads a name that does not match about 1.6 times the square of its
    // length, 25000 for 128 characters; the costliest expression allowed costs about 60 ms for 100000 readings
    private static final int MAX_READINGS = 100_000;

    private final CharSequence name;
    private final int[] readings;

    CountedName(CharSequence name) {
      this.name = name;
      this.readings = new int[1];
    }

    private CountedName(CharSequence name, int[] readings) {
      this.name = name;
      this.readings = readings;
    }

    @Override
    public int length() {
      return name.length();
    }

    @Override
    public char charAt(int index) {
      if (++readings[0] > MAX_READINGS) {
        throw new IllegalArgumentException("The regular expression reads the name too many times");
      }
      return name.charAt(index);
    }

    @Override
    public CharSequence subSequence(int start, int end) {
      return new CountedName(name.subSequence(start, end), readings);
    }

    @Override
    public String toString() {
      return name.toString();
    }
  }
}
