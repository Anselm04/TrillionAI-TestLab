import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:trillionai_testlab/main.dart';

void main() {
  test('normal API response is preserved with exact bounded bytes', () async {
    final response = await boundedApiResponse(
      Future.value(
        http.StreamedResponse(
          Stream.fromIterable([
            [123],
            [125],
          ]),
          200,
          headers: {'content-type': 'application/json'},
        ),
      ),
      budget: const Duration(seconds: 1),
      maxBytes: 2,
    );
    expect(response.body, '{}');
    expect(response.statusCode, 200);
  });
  test('excess bytes are refused and stream canceled', () async {
    bool canceled = false;
    final stream = StreamController<List<int>>(
      onCancel: () {
        canceled = true;
      },
    );
    final future = boundedApiResponse(
      Future.value(http.StreamedResponse(stream.stream, 200)),
      budget: const Duration(seconds: 1),
      maxBytes: 3,
    );
    stream.add([1, 2]);
    stream.add([3, 4]);
    await expectLater(future, throwsFormatException);
    expect(canceled, isTrue);
    await stream.close();
  });
  test('stalled response body reaches the same request deadline', () async {
    bool canceled = false;
    final stream = StreamController<List<int>>(
      onCancel: () {
        canceled = true;
      },
    );
    final future = boundedApiResponse(
      Future.value(http.StreamedResponse(stream.stream, 200)),
      budget: const Duration(milliseconds: 30),
      maxBytes: 3,
    );
    stream.add([1]);
    await expectLater(future, throwsA(isA<TimeoutException>()));
    expect(canceled, isTrue);
    await stream.close();
  });
}
